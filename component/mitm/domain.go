package mitm

import (
	"strings"
)

type domainMatcher interface {
	Match(host string) bool
}

type domainListMatcher struct {
	exact  map[string]struct{}
	suffix []string
}

func newDomainMatcher(domains []string) domainMatcher {
	m := &domainListMatcher{
		exact: make(map[string]struct{}, len(domains)),
	}
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			// "*.example.com" matches "a.example.com" but not "example.com".
			m.suffix = append(m.suffix, d[1:]) // keep leading "."
			continue
		}
		if strings.HasPrefix(d, ".") {
			// ".example.com" matches both "example.com" and "a.example.com".
			m.suffix = append(m.suffix, d)
			m.exact[strings.TrimPrefix(d, ".")] = struct{}{}
			continue
		}
		m.exact[d] = struct{}{}
		// Treat "example.com" as also matching subdomains by default.
		m.suffix = append(m.suffix, "."+d)
	}
	if len(m.exact) == 0 && len(m.suffix) == 0 {
		return nil
	}
	return m
}

func (m *domainListMatcher) Match(host string) bool {
	if m == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if _, ok := m.exact[h]; ok {
		return true
	}
	for _, suf := range m.suffix {
		// Suffix patterns always require at least one extra label (i.e. "a"+suf),
		// apex domains are handled via exact matches.
		if strings.HasSuffix(h, suf) && len(h) > len(suf) {
			return true
		}
	}
	return false
}
