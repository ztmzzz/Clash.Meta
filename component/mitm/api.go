package mitm

func ListFlowSummaries() []FlowSummary {
	s := Store()
	if s == nil {
		return []FlowSummary{}
	}
	return s.ListSummaries()
}

func GetFlow(id string) (*Flow, bool) {
	s := Store()
	if s == nil {
		return nil, false
	}
	return s.Get(id)
}

func ClearFlows() {
	s := Store()
	if s == nil {
		return
	}
	s.Clear()
}
