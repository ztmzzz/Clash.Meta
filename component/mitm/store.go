package mitm

import (
	"sync"
)

type flowStore struct {
	mu       sync.RWMutex
	capacity int
	order    []string
	byID     map[string]*Flow
}

func newFlowStore(capacity int) *flowStore {
	if capacity <= 0 {
		capacity = 200
	}
	return &flowStore{
		capacity: capacity,
		order:    make([]string, 0, capacity),
		byID:     make(map[string]*Flow, capacity),
	}
}

func (s *flowStore) Add(flow *Flow) {
	if s == nil || flow == nil {
		return
	}
	id := flow.Summary.ID
	if id == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.byID[id]; exists {
		s.byID[id] = flow
		return
	}
	s.byID[id] = flow
	s.order = append(s.order, id)

	for len(s.order) > s.capacity {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.byID, oldest)
	}
}

func (s *flowStore) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID = make(map[string]*Flow, s.capacity)
	s.order = s.order[:0]
}

func (s *flowStore) Get(id string) (*Flow, bool) {
	if s == nil || id == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	return f, ok
}

func (s *flowStore) ListSummaries() []FlowSummary {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FlowSummary, 0, len(s.order))
	for i := len(s.order) - 1; i >= 0; i-- { // newest first
		id := s.order[i]
		if f := s.byID[id]; f != nil {
			out = append(out, f.Summary)
		}
	}
	return out
}
