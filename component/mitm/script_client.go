package mitm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

type scriptClient struct {
	url   string
	token string
	hc    *http.Client
}

func newScriptClient(url, token string, timeout time.Duration) *scriptClient {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	return &scriptClient{
		url:   url,
		token: token,
		hc: &http.Client{
			Timeout: timeout,
		},
	}
}

type scriptHTTPMessage struct {
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"bodyBase64,omitempty"`
}

type scriptHTTPResponse struct {
	Status     int               `json:"status,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"bodyBase64,omitempty"`
}

type scriptCallRequest struct {
	Phase    string              `json:"phase"`
	ID       string              `json:"id"`
	Host     string              `json:"host,omitempty"`
	Scheme   string              `json:"scheme,omitempty"`
	Request  scriptHTTPMessage   `json:"request"`
	Response *scriptHTTPResponse `json:"response,omitempty"`
}

type scriptRequestMod struct {
	Method        *string           `json:"method,omitempty"`
	Path          *string           `json:"path,omitempty"`
	SetHeaders    map[string]string `json:"setHeaders,omitempty"`
	RemoveHeaders []string          `json:"removeHeaders,omitempty"`
	BodyBase64    *string           `json:"bodyBase64,omitempty"`
}

type scriptResponseMod struct {
	Status        *int              `json:"status,omitempty"`
	SetHeaders    map[string]string `json:"setHeaders,omitempty"`
	RemoveHeaders []string          `json:"removeHeaders,omitempty"`
	BodyBase64    *string           `json:"bodyBase64,omitempty"`
}

type scriptCallResponse struct {
	Request  *scriptRequestMod  `json:"request,omitempty"`
	Response *scriptResponseMod `json:"response,omitempty"`
	Reply    *scriptResponseMod `json:"reply,omitempty"`
	Error    string             `json:"error,omitempty"`
}

func (s *scriptClient) Call(payload scriptCallRequest) (scriptCallResponse, error) {
	var out scriptCallResponse
	if s == nil || s.url == "" {
		return out, errors.New("script client not configured")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequest("POST", s.url, bytes.NewReader(b))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return out, errors.New(resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return out, err
	}
	if len(data) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, err
	}
	return out, nil
}

func headersToStringMap(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	m := make(map[string]string, len(h))
	for k, vv := range h {
		if len(vv) == 0 {
			continue
		}
		// Join multiple header values conservatively.
		if len(vv) == 1 {
			m[k] = vv[0]
		} else {
			// RFC 7230 allows comma-joining for many headers; scripts can override as needed.
			var buf bytes.Buffer
			for i, v := range vv {
				if i > 0 {
					buf.WriteString(", ")
				}
				buf.WriteString(v)
			}
			m[k] = buf.String()
		}
	}
	return m
}
