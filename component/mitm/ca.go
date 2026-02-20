package mitm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/tls"
)

type caSigner struct {
	caCert *x509.Certificate
	caKey  crypto.Signer

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

func newCASigner(caCertPEM, caKeyPEM string) (*caSigner, error) {
	caCertPEM = strings.TrimSpace(caCertPEM)
	caKeyPEM = strings.TrimSpace(caKeyPEM)
	if caCertPEM == "" || caKeyPEM == "" {
		return nil, errors.New("ca-cert/ca-key is empty")
	}

	certs, err := parseCertificatesPEM([]byte(caCertPEM))
	if err != nil {
		return nil, fmt.Errorf("parse ca-cert: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("ca-cert contains no certificate")
	}
	caCert := certs[0]

	key, err := parsePrivateKeyPEM([]byte(caKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parse ca-key: %w", err)
	}
	if !publicKeyEqual(key.Public(), caCert.PublicKey) {
		return nil, errors.New("ca-key does not match ca-cert public key")
	}

	return &caSigner{
		caCert: caCert,
		caKey:  key,
		cache:  make(map[string]*tls.Certificate, 128),
	}, nil
}

func (s *caSigner) GetOrCreateLeaf(host string) (*tls.Certificate, error) {
	if s == nil {
		return nil, errors.New("ca signer is nil")
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return nil, errors.New("empty host")
	}

	s.mu.RLock()
	if cert, ok := s.cache[h]; ok {
		s.mu.RUnlock()
		return cert, nil
	}
	s.mu.RUnlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: h},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{h},
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, s.caCert, leafKey.Public(), s.caKey)
	if err != nil {
		return nil, err
	}

	cert := &tls.Certificate{
		Certificate: [][]byte{der, s.caCert.Raw},
		PrivateKey:  leafKey,
	}

	s.mu.Lock()
	// double-check in case another goroutine created it
	if existing, ok := s.cache[h]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	s.cache[h] = cert
	s.mu.Unlock()
	return cert, nil
}

func parseCertificatesPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func parsePrivateKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			// Try PKCS8 first.
			if keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if s, ok := keyAny.(crypto.Signer); ok {
					return s, nil
				}
			}
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}
	return nil, errors.New("no supported private key found")
}

// Ensure rsa.PrivateKey implements crypto.Signer at compile time (it does).
var _ crypto.Signer = (*rsa.PrivateKey)(nil)

func publicKeyEqual(a any, b any) bool {
	switch aKey := a.(type) {
	case *rsa.PublicKey:
		bKey, ok := b.(*rsa.PublicKey)
		return ok && aKey.E == bKey.E && aKey.N.Cmp(bKey.N) == 0
	case *ecdsa.PublicKey:
		bKey, ok := b.(*ecdsa.PublicKey)
		return ok && aKey.Curve == bKey.Curve && aKey.X.Cmp(bKey.X) == 0 && aKey.Y.Cmp(bKey.Y) == 0
	default:
		// unsupported key types (ed25519, etc.) are rejected by parsePrivateKeyPEM anyway
		return false
	}
}
