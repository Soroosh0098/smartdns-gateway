package main

import (
	"strings"
)

func canonical(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
func (s *service) selected(name string) bool {
	s.domainMu.RLock()
	defer s.domainMu.RUnlock()
	name = canonical(name)
	if s.directHosts[name] {
		return false
	}
	for _, d := range s.domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}
