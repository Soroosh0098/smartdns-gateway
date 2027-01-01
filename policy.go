package main

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const maxPolicyRules = 8192
const maxPolicyHistory = 5
const maxPolicyHistoryBytes = 128 * 1024

type policySet struct {
	Domains        []string `json:"domains"`
	DirectHosts    []string `json:"directHosts"`
	RelayHosts     []string `json:"relayHosts,omitempty"`
	DirectSuffixes []string `json:"directSuffixes,omitempty"`
	DenyHosts      []string `json:"denyHosts,omitempty"`
	DenySuffixes   []string `json:"denySuffixes,omitempty"`
}

type policyIndex struct {
	relaySuffix  map[string]bool
	relayHost    map[string]bool
	directHost   map[string]bool
	directSuffix map[string]bool
	denyHost     map[string]bool
	denySuffix   map[string]bool
}

type policyDecision struct {
	Action   string `json:"action"`
	RuleType string `json:"ruleType"`
	Match    string `json:"match,omitempty"`
}

type policySnapshot struct {
	Revision uint64    `json:"revision"`
	At       time.Time `json:"at"`
	Rules    policySet `json:"rules"`
}
type policyHistorySummary struct {
	Revision  uint64    `json:"revision"`
	At        time.Time `json:"at"`
	RuleCount int       `json:"ruleCount"`
}

func ruleMap(values []string) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}
func compilePolicy(r policySet) policyIndex {
	return policyIndex{relaySuffix: ruleMap(r.Domains), relayHost: ruleMap(r.RelayHosts), directHost: ruleMap(r.DirectHosts), directSuffix: ruleMap(r.DirectSuffixes), denyHost: ruleMap(r.DenyHosts), denySuffix: ruleMap(r.DenySuffixes)}
}

func suffixMatch(name string, rules map[string]bool) string {
	if len(rules) == 0 {
		return ""
	}
	// Longest matching literal DNS label suffix, no substring/wildcard.
	for suffix := name; ; {
		if rules[suffix] {
			return suffix
		}
		_, rest, ok := strings.Cut(suffix, ".")
		if !ok {
			return ""
		}
		suffix = rest
	}
}

// A protected gateway endpoint is never selected or denied. Denial wins,
// then any explicit direct rule, then explicit relay. The longest suffix
// within one action is reported for diagnostics; direct wins over relay
// even if the relay rule is more specific.
func (p policyIndex) decide(name, portal string) policyDecision {
	name = canonical(name)
	if name == portal || strings.HasSuffix(name, "."+portal) {
		return policyDecision{Action: "protected", RuleType: "gateway"}
	}
	if p.denyHost[name] {
		return policyDecision{Action: "deny", RuleType: "denyHost", Match: name}
	}
	if v := suffixMatch(name, p.denySuffix); v != "" {
		return policyDecision{Action: "deny", RuleType: "denySuffix", Match: v}
	}
	if p.directHost[name] {
		return policyDecision{Action: "direct", RuleType: "directHost", Match: name}
	}
	if v := suffixMatch(name, p.directSuffix); v != "" {
		return policyDecision{Action: "direct", RuleType: "directSuffix", Match: v}
	}
	if validHostname(name) {
		if p.relayHost[name] {
			return policyDecision{Action: "relay", RuleType: "relayHost", Match: name}
		}
		if v := suffixMatch(name, p.relaySuffix); v != "" {
			return policyDecision{Action: "relay", RuleType: "relaySuffix", Match: v}
		}
	}
	return policyDecision{Action: "direct", RuleType: "default"}
}

func (s *service) decide(name string) policyDecision {
	if s.protectedHost(name) {
		return policyDecision{Action: "protected", RuleType: "gateway"}
	}
	s.domainMu.RLock()
	defer s.domainMu.RUnlock()
	return s.ruleIndex.decide(name, s.domain)
}

func (r policySet) count() int {
	return len(r.Domains) + len(r.DirectHosts) + len(r.RelayHosts) + len(r.DirectSuffixes) + len(r.DenyHosts) + len(r.DenySuffixes)
}

// Only direct and deny suffixes may be public suffixes such as "ir" or
// "co.uk". Selected relay rules never accept a public suffix/blanket TLD.
func normalizePolicy(r policySet, portal string) (policySet, error) {
	normalize := func(list []string, kind string, required bool) ([]string, error) {
		if len(list) > 2048 {
			return nil, errors.New("too many rules of one type")
		}
		if !required && len(list) == 0 {
			return nil, nil
		}
		out := make([]string, 0, len(list))
		suffix := kind == "directSuffix" || kind == "denySuffix"
		for _, v := range list {
			v = canonical(strings.TrimSpace(v))
			if suffix {
				v = strings.TrimPrefix(v, ".")
			}
			valid := validHostname(v)
			if suffix && !strings.Contains(v, ".") {
				ps, icann := publicsuffix.PublicSuffix(v)
				valid = v != "" && ps == v && icann
			}
			if !valid {
				return nil, errors.New("invalid policy hostname or suffix")
			}
			protect := v == portal || strings.HasSuffix(v, "."+portal)
			ancestor := strings.HasSuffix(portal, "."+v)
			switch kind {
			case "relaySuffix", "relayHost", "directHost":
				if publicSuffix(v) || protect || ancestor {
					return nil, errors.New("invalid selected or exact direct rule")
				}
			case "denyHost", "denySuffix":
				if protect || ancestor {
					return nil, errors.New("deny rule conflicts with protected gateway")
				}
			}
			out = append(out, v)
		}
		slices.Sort(out)
		return slices.Compact(out), nil
	}
	var err error
	if r.Domains, err = normalize(r.Domains, "relaySuffix", true); err != nil {
		return r, err
	}
	if r.DirectHosts, err = normalize(r.DirectHosts, "directHost", true); err != nil {
		return r, err
	}
	if r.RelayHosts, err = normalize(r.RelayHosts, "relayHost", false); err != nil {
		return r, err
	}
	if r.DirectSuffixes, err = normalize(r.DirectSuffixes, "directSuffix", false); err != nil {
		return r, err
	}
	if r.DenyHosts, err = normalize(r.DenyHosts, "denyHost", false); err != nil {
		return r, err
	}
	if r.DenySuffixes, err = normalize(r.DenySuffixes, "denySuffix", false); err != nil {
		return r, err
	}
	if r.count() > maxPolicyRules {
		return r, errors.New("too many total policy rules")
	}
	// Preserve legacy catalog byte-size constraints.
	if _, err = parseDomains([]byte(strings.Join(r.Domains, "\n")), portal); err != nil {
		return r, err
	}
	if _, err = parseDirectHosts([]byte(strings.Join(r.DirectHosts, "\n")), portal); err != nil {
		return r, err
	}
	return r, nil
}

func (st managedState) ruleSet() policySet {
	return policySet{Domains: st.Domains, DirectHosts: st.DirectHosts, RelayHosts: st.RelayHosts, DirectSuffixes: st.DirectSuffixes, DenyHosts: st.DenyHosts, DenySuffixes: st.DenySuffixes}
}
func (st *managedState) setRules(r policySet) {
	st.Domains = r.Domains
	st.DirectHosts = r.DirectHosts
	st.RelayHosts = r.RelayHosts
	st.DirectSuffixes = r.DirectSuffixes
	st.DenyHosts = r.DenyHosts
	st.DenySuffixes = r.DenySuffixes
}

// Legacy file mode retains its two lists; managed mode compiles all six.
func (s *service) installRuleIndexLocked(r policySet) {
	s.domains = slices.Clone(r.Domains)
	s.directHosts = maps.Clone(ruleMap(r.DirectHosts))
	s.ruleIndex = compilePolicy(r)
}

func normalizeHistory(history []policySnapshot, portal string, currentRevision uint64) ([]policySnapshot, error) {
	if len(history) == 0 {
		return nil, nil
	}
	if len(history) > maxPolicyHistory {
		return nil, errors.New("policy history exceeds bound")
	}
	out := slices.Clone(history)
	var last uint64
	for i, h := range out {
		if h.Revision <= last || h.Revision >= currentRevision || h.At.IsZero() || h.Rules.Domains == nil || h.Rules.DirectHosts == nil {
			return nil, errors.New("invalid policy history")
		}
		r, err := normalizePolicy(h.Rules, portal)
		if err != nil {
			return nil, err
		}
		out[i].Rules = r
		last = h.Revision
	}
	if b, err := json.Marshal(out); err != nil || len(b) > maxPolicyHistoryBytes {
		return nil, errors.New("policy history exceeds size bound")
	}
	return out, nil
}

// History is private, bounded by count and bytes. For unusually large
// policies, the oldest snapshots are dropped rather than rejecting a
// legitimate new policy or making state unbounded.
func withPolicyHistory(st managedState, now time.Time) []policySnapshot {
	h := append(slices.Clone(st.PolicyHistory), policySnapshot{Revision: st.Revision, At: now.UTC(), Rules: st.ruleSet()})
	for len(h) > 0 {
		b, err := json.Marshal(h)
		if len(h) <= maxPolicyHistory && err == nil && len(b) <= maxPolicyHistoryBytes {
			return h
		}
		h = h[1:]
	}
	return nil
}
func trimHistoryToState(st managedState) managedState {
	for len(st.PolicyHistory) > 0 {
		b, e := json.MarshalIndent(st, "", "  ")
		if e == nil && len(b)+1 <= maxManagedBytes {
			break
		}
		st.PolicyHistory = st.PolicyHistory[1:]
	}
	if len(st.PolicyHistory) == 0 {
		st.PolicyHistory = nil
	}
	return st
}
func historySummaries(h []policySnapshot) []policyHistorySummary {
	out := make([]policyHistorySummary, 0, len(h))
	for _, entry := range h {
		out = append(out, policyHistorySummary{Revision: entry.Revision, At: entry.At, RuleCount: entry.Rules.count()})
	}
	return out
}

func emptyRuleList(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
