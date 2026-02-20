package mitm

import (
	"net"
	"net/http"
	"time"
)

type FlowSummary struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Scheme    string    `json:"scheme"`
	Status    int       `json:"status"`
	Error     string    `json:"error,omitempty"`
	SrcAddr   string    `json:"src-addr,omitempty"`
	DstAddr   string    `json:"dst-addr,omitempty"`
	Truncated bool      `json:"truncated"`
}

type Flow struct {
	Summary FlowSummary `json:"summary"`

	Request struct {
		Header http.Header `json:"header"`
		Body   []byte      `json:"body,omitempty"` // base64 in json
	} `json:"request"`

	Response struct {
		Header http.Header `json:"header"`
		Body   []byte      `json:"body,omitempty"` // base64 in json
	} `json:"response"`
}

func newFlowSummary(id, host, method, scheme, path string, src, dst net.Addr) FlowSummary {
	s := FlowSummary{
		ID:     id,
		Time:   time.Now(),
		Host:   host,
		Method: method,
		Scheme: scheme,
		Path:   path,
		Status: 0,
	}
	if src != nil {
		s.SrcAddr = src.String()
	}
	if dst != nil {
		s.DstAddr = dst.String()
	}
	return s
}
