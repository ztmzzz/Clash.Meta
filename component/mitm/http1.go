package mitm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"

	"github.com/metacubex/tls"

	"time"
)

func HandleTLSAndCaptureHTTP11(inbound net.Conn, outbound net.Conn, host string) bool {
	cfg := globalCfg.Load()
	if cfg == nil || !cfg.Enable || cfg.signer == nil || cfg.store == nil || cfg.matcher == nil {
		return false
	}
	if host == "" || !cfg.matcher.Match(host) {
		return false
	}

	leaf, err := cfg.signer.GetOrCreateLeaf(host)
	if err != nil {
		log.Debugln("[MITM] create leaf cert failed: %v", err)
		return false
	}

	serverTLS := tls.Server(inbound, &tls.Config{
		Time: ntp.Now,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi != nil && chi.ServerName != "" && !strings.EqualFold(chi.ServerName, host) {
				// Prefer ClientHello SNI for certificate generation when present.
				cert, err := cfg.signer.GetOrCreateLeaf(chi.ServerName)
				if err == nil {
					return cert, nil
				}
			}
			return leaf, nil
		},
	// HTTP/1.1 only for now. If we advertise "h2" here, some clients will
	// negotiate HTTP/2 and we'll end up relaying h2 bytes to an upstream that
	// may not support it (causing hangs/timeouts).
	NextProtos: []string{"http/1.1"},
	})
	if err := serverTLS.Handshake(); err != nil {
		log.Debugln("[MITM] client tls handshake failed: %v", err)
		return true
	}
	clientProto := serverTLS.ConnectionState().NegotiatedProtocol

	// HTTP/2 or other protocols: we don't capture for now, but still need to relay.
	if clientProto != "" && clientProto != "http/1.1" {
		clientTLS := tls.Client(outbound, &tls.Config{
			Time:               ntp.Now,
			ServerName:         host,
			NextProtos:         pickALPN(clientProto),
			InsecureSkipVerify: cfg.SkipVerify,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := clientTLS.HandshakeContext(ctx); err != nil {
			log.Debugln("[MITM] upstream tls handshake failed: %v", err)
			_ = serverTLS.Close()
			return true
		}
		N.Relay(serverTLS, clientTLS)
		return true
	}

	// HTTP/1.1 capture.
	clientTLS := tls.Client(outbound, &tls.Config{
		Time:               ntp.Now,
		ServerName:         host,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: cfg.SkipVerify,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := clientTLS.HandshakeContext(ctx); err != nil {
		log.Debugln("[MITM] upstream tls handshake failed: %v", err)
		_ = serverTLS.Close()
		return true
	}

	captureHTTP11(serverTLS, clientTLS, host, cfg)
	return true
}

func pickALPN(clientProto string) []string {
	if clientProto == "" {
		return nil
	}
	return []string{clientProto}
}

type tapReadCloser struct {
	rc        io.ReadCloser
	limit     int
	captured  bytes.Buffer
	truncated bool
}

func (t *tapReadCloser) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 && t.limit > 0 {
		remain := t.limit - t.captured.Len()
		if remain > 0 {
			if n <= remain {
				_, _ = t.captured.Write(p[:n])
			} else {
				_, _ = t.captured.Write(p[:remain])
				t.truncated = true
			}
		} else {
			t.truncated = true
		}
	}
	return n, err
}

func (t *tapReadCloser) Close() error { return t.rc.Close() }

type closingReadCloser struct {
	r io.Reader
	c io.Closer
}

func (c *closingReadCloser) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *closingReadCloser) Close() error {
	if c.c != nil {
		return c.c.Close()
	}
	return nil
}

func readBodyUpToMax(rc io.ReadCloser, maxBytes int) (data []byte, tooLarge bool, err error) {
	if rc == nil || rc == http.NoBody || maxBytes <= 0 {
		return nil, false, nil
	}
	// Read up to maxBytes+1 to determine "too large" without unbounded buffering.
	data, err = io.ReadAll(io.LimitReader(rc, int64(maxBytes)+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxBytes {
		return data, true, nil
	}
	return data, false, nil
}

func applyHeaderMods(h http.Header, set map[string]string, remove []string) {
	for _, k := range remove {
		if k == "" {
			continue
		}
		ck := http.CanonicalHeaderKey(k)
		if ck == "Host" || strings.EqualFold(k, "host") {
			continue
		}
		h.Del(ck)
	}
	for k, v := range set {
		if k == "" {
			continue
		}
		ck := http.CanonicalHeaderKey(k)
		if ck == "Host" || strings.EqualFold(k, "host") {
			continue
		}
		h.Set(ck, v)
	}
}

func parsePath(p string) (path, rawQuery string, ok bool) {
	if p == "" {
		return "", "", false
	}
	u, err := url.ParseRequestURI(p)
	if err == nil {
		return u.Path, u.RawQuery, true
	}
	// Allow callers to pass origin-form path without scheme/host.
	if strings.HasPrefix(p, "/") {
		u, err = url.ParseRequestURI("http://h" + p)
		if err == nil {
			return u.Path, u.RawQuery, true
		}
	}
	return "", "", false
}

func statusString(code int) string {
	if code <= 0 {
		return ""
	}
	if t := http.StatusText(code); t != "" {
		return fmt.Sprintf("%d %s", code, t)
	}
	return fmt.Sprintf("%d", code)
}

func captureHTTP11(clientConn net.Conn, upstreamConn net.Conn, host string, cfg *runtimeConfig) {
	maxBytes := 0
	store := (*flowStore)(nil)
	scriptEnabled := false
	sc := (*scriptClient)(nil)
	if cfg != nil {
		maxBytes = cfg.CaptureMaxBytes
		store = cfg.store
		scriptEnabled = cfg.ScriptEnable && cfg.script != nil
		sc = cfg.script
	}

	clientReader := bufio.NewReader(clientConn)
	upstreamReader := bufio.NewReader(upstreamConn)

	for {
		req, err := http.ReadRequest(clientReader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			// Fallback to raw relay for unknown/non-HTTP traffic on this TLS connection.
			clientNet := N.WarpConnWithBioReader(clientConn, clientReader)
			upNet := N.WarpConnWithBioReader(upstreamConn, upstreamReader)
			N.Relay(clientNet, upNet)
			return
		}

		id := utils.NewUUIDV4().String()
		path := ""
		if req.URL != nil {
			path = req.URL.RequestURI()
		}
		summary := newFlowSummary(id, host, req.Method, "https", path, clientConn.RemoteAddr(), clientConn.LocalAddr())
		log.Debugln("[MITM] %s http1 request: %s %s", id, req.Method, path)

		flow := &Flow{Summary: summary}
		var reqCaptured []byte
		var reqTruncated bool
		var reqBodyForScript []byte
		reqBodyEligible := scriptEnabled
		var reqTap *tapReadCloser

		if scriptEnabled && req.Body != nil && req.Body != http.NoBody && maxBytes > 0 {
			// If Content-Length is known and already exceeds the limit, bypass scripts and
			// avoid pre-reading the body (stream it through to upstream instead).
			if req.ContentLength > int64(maxBytes) && req.ContentLength != -1 {
				reqBodyEligible = false
				reqTap = &tapReadCloser{rc: req.Body, limit: maxBytes}
				req.Body = reqTap
			} else {
			orig := req.Body
			body, tooLarge, rerr := readBodyUpToMax(orig, maxBytes)
			if rerr != nil {
				summary.Error = rerr.Error()
				flow.Summary = summary
				store.Add(flow)
				return
			}
			if tooLarge {
				reqCaptured = append([]byte(nil), body[:maxBytes]...)
				reqTruncated = true
				req.Body = &closingReadCloser{r: io.MultiReader(bytes.NewReader(body), orig), c: orig}
				reqBodyEligible = false
			} else {
				_ = orig.Close()
				reqBodyForScript = body
				reqCaptured = append([]byte(nil), body...)
				req.Body = io.NopCloser(bytes.NewReader(body))
			}
			}
		} else {
			if req.Body != nil && req.Body != http.NoBody && maxBytes > 0 {
				reqTap = &tapReadCloser{rc: req.Body, limit: maxBytes}
				req.Body = reqTap
			}
		}

		// Run request script (may short-circuit with a reply).
		if scriptEnabled && reqBodyEligible {
			callReq := scriptCallRequest{
				Phase:  "request",
				ID:     id,
				Host:   host,
				Scheme: "https",
				Request: scriptHTTPMessage{
					Method:     req.Method,
					Path:       path,
					Headers:    headersToStringMap(req.Header),
					BodyBase64: base64.StdEncoding.EncodeToString(reqBodyForScript),
				},
			}
			callRes, serr := sc.Call(callReq)
			if serr != nil {
				log.Debugln("[MITM] script call failed: %v", serr)
			} else {
				if callRes.Error != "" {
					log.Debugln("[MITM] script error: %s", callRes.Error)
				}
				if callRes.Reply != nil {
					replyInvalid := false
					replyBody := []byte(nil)
					if callRes.Reply.BodyBase64 != nil && *callRes.Reply.BodyBase64 != "" {
						b, derr := base64.StdEncoding.DecodeString(*callRes.Reply.BodyBase64)
						if derr == nil {
							if maxBytes > 0 && len(b) > maxBytes {
								log.Debugln("[MITM] script reply body too large: %d > %d", len(b), maxBytes)
								replyInvalid = true
							} else {
								replyBody = b
							}
						}
					}
					if replyInvalid {
						// Ignore reply and continue upstream forwarding.
					} else {
						code := 200
						if callRes.Reply.Status != nil && *callRes.Reply.Status > 0 {
							code = *callRes.Reply.Status
						}
						rh := make(http.Header)
						applyHeaderMods(rh, callRes.Reply.SetHeaders, callRes.Reply.RemoveHeaders)
						rh.Set("Content-Length", fmt.Sprintf("%d", len(replyBody)))
						rh.Set("Connection", "close")
						log.Debugln("[MITM] %s http1 reply short-circuit: %d", id, code)
						// Write response manually to avoid subtle behaviors across different net.Conn
						// implementations (and ensure Content-Length is always honored).
						var buf bytes.Buffer
						fmt.Fprintf(&buf, "HTTP/1.1 %s\r\n", statusString(code))
						for k, vv := range rh {
							for _, v := range vv {
								fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
							}
						}
						buf.WriteString("\r\n")
						buf.Write(replyBody)
						if _, werr := clientConn.Write(buf.Bytes()); werr != nil {
							summary.Error = werr.Error()
							log.Debugln("[MITM] write reply failed: %v", werr)
						}
						// Ensure the client observes the end of the response promptly.
						_ = clientConn.Close()
						_ = upstreamConn.Close()
						_ = req.Body.Close()

						summary.Status = code
						flow.Summary = summary
						flow.Request.Header = req.Header.Clone()
						if reqCaptured == nil && reqTap != nil {
							reqCaptured = append([]byte(nil), reqTap.captured.Bytes()...)
							reqTruncated = reqTap.truncated
						}
						flow.Request.Body = reqCaptured
						flow.Response.Header = rh.Clone()
						flow.Response.Body = append([]byte(nil), replyBody...)
						if reqTruncated {
							flow.Summary.Truncated = true
						}
						store.Add(flow)
						return
					}
				}
				if callRes.Request != nil {
					if callRes.Request.Method != nil && *callRes.Request.Method != "" {
						req.Method = *callRes.Request.Method
						summary.Method = req.Method
					}
					if callRes.Request.Path != nil && *callRes.Request.Path != "" {
						if req.URL != nil {
							p, q, ok := parsePath(*callRes.Request.Path)
							if ok {
								req.URL.Path = p
								req.URL.RawQuery = q
								path = req.URL.RequestURI()
								summary.Path = path
							}
						}
					}
					applyHeaderMods(req.Header, callRes.Request.SetHeaders, callRes.Request.RemoveHeaders)
					if callRes.Request.BodyBase64 != nil {
						b, derr := base64.StdEncoding.DecodeString(*callRes.Request.BodyBase64)
						if derr == nil {
							if maxBytes > 0 && len(b) > maxBytes {
								log.Debugln("[MITM] script request body too large: %d > %d", len(b), maxBytes)
							} else {
								reqCaptured = append([]byte(nil), b...)
								reqBodyForScript = b
								req.Body = io.NopCloser(bytes.NewReader(b))
								req.ContentLength = int64(len(b))
								req.Header.Del("Transfer-Encoding")
								req.Header.Set("Content-Length", fmt.Sprintf("%d", len(b)))
							}
						}
					}
				}
			}
		}

		// Ensure request is in origin-form for an upstream server connection.
		req.RequestURI = ""
		if req.Host == "" {
			req.Host = host
		}
		if req.URL != nil {
			req.URL.Scheme = ""
			req.URL.Host = ""
		}

		if err := req.Write(upstreamConn); err != nil {
			summary.Error = err.Error()
			flow.Summary = summary
			flow.Request.Header = req.Header.Clone()
			if reqCaptured == nil && reqTap != nil {
				reqCaptured = append([]byte(nil), reqTap.captured.Bytes()...)
				reqTruncated = reqTap.truncated
			}
			flow.Request.Body = reqCaptured
			if reqTruncated {
				flow.Summary.Truncated = true
			}
			store.Add(flow)
			return
		}
		log.Debugln("[MITM] %s http1 forwarded to upstream", id)
		_ = req.Body.Close()
		if reqCaptured == nil && reqTap != nil {
			reqCaptured = append([]byte(nil), reqTap.captured.Bytes()...)
			reqTruncated = reqTap.truncated
		}

		// Handle possible 100-continue response(s).
		var resp *http.Response
		for {
			log.Debugln("[MITM] %s http1 waiting upstream response", id)
			resp, err = http.ReadResponse(upstreamReader, req)
			if err != nil {
				summary.Error = err.Error()
				store.Add(&Flow{Summary: summary})
				return
			}
			if resp.StatusCode != http.StatusContinue {
				break
			}
			_ = resp.Write(clientConn)
			_ = resp.Body.Close()
		}

		summary.Status = resp.StatusCode
		log.Debugln("[MITM] %s http1 upstream response: %d", id, resp.StatusCode)

		var respCaptured []byte
		var respTruncated bool
		respBodyEligible := scriptEnabled
		var respBodyForScript []byte
		var respTap *tapReadCloser

		if scriptEnabled && resp.Body != nil && resp.Body != http.NoBody && maxBytes > 0 {
			// Prefer a header-based size check when possible to avoid buffering for large bodies.
			if resp.ContentLength > int64(maxBytes) && resp.ContentLength != -1 {
				respBodyEligible = false
				respTap = &tapReadCloser{rc: resp.Body, limit: maxBytes}
				resp.Body = respTap
			} else {
			orig := resp.Body
			body, tooLarge, rerr := readBodyUpToMax(orig, maxBytes)
			if rerr != nil {
				summary.Error = rerr.Error()
				flow.Summary = summary
				store.Add(flow)
				return
			}
			if tooLarge {
				respCaptured = append([]byte(nil), body[:maxBytes]...)
				respTruncated = true
				resp.Body = &closingReadCloser{r: io.MultiReader(bytes.NewReader(body), orig), c: orig}
				respBodyEligible = false
			} else {
				_ = orig.Close()
				respBodyForScript = body
				respCaptured = append([]byte(nil), body...)
				resp.Body = io.NopCloser(bytes.NewReader(body))
			}
			}
		} else {
			if resp.Body != nil && resp.Body != http.NoBody && maxBytes > 0 {
				respTap = &tapReadCloser{rc: resp.Body, limit: maxBytes}
				resp.Body = respTap
			}
		}

		// Run response script.
		if scriptEnabled && respBodyEligible {
			callReq := scriptCallRequest{
				Phase:  "response",
				ID:     id,
				Host:   host,
				Scheme: "https",
				Request: scriptHTTPMessage{
					Method:     req.Method,
					Path:       path,
					Headers:    headersToStringMap(req.Header),
					BodyBase64: base64.StdEncoding.EncodeToString(reqBodyForScript),
				},
				Response: &scriptHTTPResponse{
					Status:     resp.StatusCode,
					Headers:    headersToStringMap(resp.Header),
					BodyBase64: base64.StdEncoding.EncodeToString(respBodyForScript),
				},
			}
			callRes, serr := sc.Call(callReq)
			if serr != nil {
				log.Debugln("[MITM] script call failed: %v", serr)
			} else {
				if callRes.Error != "" {
					log.Debugln("[MITM] script error: %s", callRes.Error)
				}
				if callRes.Response != nil {
					if callRes.Response.Status != nil && *callRes.Response.Status > 0 {
						resp.StatusCode = *callRes.Response.Status
						resp.Status = statusString(resp.StatusCode)
						summary.Status = resp.StatusCode
					}
					applyHeaderMods(resp.Header, callRes.Response.SetHeaders, callRes.Response.RemoveHeaders)
					if callRes.Response.BodyBase64 != nil {
						b, derr := base64.StdEncoding.DecodeString(*callRes.Response.BodyBase64)
						if derr == nil {
							if maxBytes > 0 && len(b) > maxBytes {
								log.Debugln("[MITM] script response body too large: %d > %d", len(b), maxBytes)
							} else {
								respCaptured = append([]byte(nil), b...)
								respBodyForScript = b
								resp.Body = io.NopCloser(bytes.NewReader(b))
								resp.ContentLength = int64(len(b))
								resp.Header.Del("Transfer-Encoding")
								resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(b)))
							}
						}
					}
				}
			}
		}

		log.Debugln("[MITM] %s http1 writing response to client", id)
		writeErr := resp.Write(clientConn)
		_ = resp.Body.Close()
		if respCaptured == nil && respTap != nil {
			respCaptured = append([]byte(nil), respTap.captured.Bytes()...)
			respTruncated = respTap.truncated
		}

		flow.Summary = summary
		flow.Request.Header = req.Header.Clone()
		flow.Request.Body = reqCaptured
		flow.Response.Header = resp.Header.Clone()
		flow.Response.Body = respCaptured
		if reqTruncated || respTruncated {
			flow.Summary.Truncated = true
		}
		if writeErr != nil {
			flow.Summary.Error = writeErr.Error()
		}
		store.Add(flow)

		if isUpgrade(req, resp) {
			clientNet := N.WarpConnWithBioReader(clientConn, clientReader)
			upNet := N.WarpConnWithBioReader(upstreamConn, upstreamReader)
			N.Relay(clientNet, upNet)
			return
		}
		if req.Close || resp.Close {
			return
		}
	}
}

func isUpgrade(req *http.Request, resp *http.Response) bool {
	if req == nil || resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return true
	}
	conn := strings.ToLower(resp.Header.Get("Connection"))
	if strings.Contains(conn, "upgrade") {
		return true
	}
	return false
}
