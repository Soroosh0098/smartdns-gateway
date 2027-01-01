package main

import (
	"net/http"
	"strings"
	"time"
)

type policyInspectionRequest struct {
	Revision        uint64     `json:"revision"`
	Hostname        string     `json:"hostname,omitempty"`
	Rules           *policySet `json:"rules,omitempty"`
	RestoreRevision uint64     `json:"restoreRevision,omitempty"`
}

func (s *service) policyInspectionAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	m := s.management
	if m == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON required", 415)
		return
	}
	if !s.policyPreviews.permit(clientIP(r), time.Now(), time.Minute, 120, 30) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate limit", 429)
		return
	}
	var req policyInspectionRequest
	if decodeStrict(http.MaxBytesReader(w, r.Body, maxManagedBytes), &req) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	m.mu.Lock()
	if req.Revision != m.state.Revision {
		m.mu.Unlock()
		http.Error(w, "revision conflict; refresh", 409)
		return
	}
	// The committed state is immutable until replaced under the same lock.
	// Keep only the relevant policy metadata, release locks before validation.
	current := m.state.ruleSet()
	revision := m.state.Revision
	history := m.state.PolicyHistory
	m.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/history") {
		if req.Hostname != "" || req.Rules != nil || req.RestoreRevision == 0 {
			http.Error(w, "invalid history request", 400)
			return
		}
		for _, entry := range history {
			if entry.Revision == req.RestoreRevision {
				rules := entry.Rules
				// Explicit empty arrays are essential for a draft that
				// clears rule types introduced after that snapshot.
				rules.RelayHosts = emptyRuleList(rules.RelayHosts)
				rules.DirectSuffixes = emptyRuleList(rules.DirectSuffixes)
				rules.DenyHosts = emptyRuleList(rules.DenyHosts)
				rules.DenySuffixes = emptyRuleList(rules.DenySuffixes)
				jsonReply(w, 200, map[string]any{"revision": revision, "sourceRevision": entry.Revision, "rules": map[string]any{"domains": rules.Domains, "directHosts": rules.DirectHosts, "relayHosts": rules.RelayHosts, "directSuffixes": rules.DirectSuffixes, "denyHosts": rules.DenyHosts, "denySuffixes": rules.DenySuffixes}})
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	host := canonical(strings.TrimSpace(req.Hostname))
	if req.RestoreRevision != 0 || !validHostname(host) {
		http.Error(w, "invalid preview hostname", 400)
		return
	}
	draft := req.Rules != nil
	if draft {
		// A preview must be complete, not silently evaluate partial
		// rules. This does not resolve or contact any destination.
		if req.Rules.Domains == nil || req.Rules.DirectHosts == nil || req.Rules.RelayHosts == nil || req.Rules.DirectSuffixes == nil || req.Rules.DenyHosts == nil || req.Rules.DenySuffixes == nil {
			http.Error(w, "complete draft required", 400)
			return
		}
		var err error
		current, err = normalizePolicy(*req.Rules, s.domain)
		if err == nil {
			err = validateAliasPolicy(s.aliases, current, nil, revision)
		}
		if err != nil {
			http.Error(w, "invalid policy draft", 400)
			return
		}
	}
	decision := compilePolicy(current).decide(host, s.domain)
	if s.protectedHost(host) {
		decision = policyDecision{Action: "protected", RuleType: "gateway"}
	}
	jsonReply(w, 200, map[string]any{"revision": revision, "draft": draft, "action": decision.Action, "ruleType": decision.RuleType, "match": decision.Match})
}
