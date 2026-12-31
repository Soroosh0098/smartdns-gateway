package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestExplicitPolicyPrecedence(t *testing.T) {
	portal := "dns.example.ir"
	rules, err := normalizePolicy(policySet{
		Domains:        []string{"example.org", "nested.example.org", "service.example.ir"},
		DirectHosts:    []string{"www.example.org"},
		RelayHosts:     []string{"one.example.com", "api.example.ir", "private.example.org"},
		DirectSuffixes: []string{".IR", "direct.example.org", "example.ir"},
		DenyHosts:      []string{"private.example.org"},
		DenySuffixes:   []string{"blocked.example.org", "deep.blocked.example.org"},
	}, portal)
	if err != nil {
		t.Fatal(err)
	}
	p := compilePolicy(rules)
	for _, tc := range []struct{ name, action, typ, match string }{
		{"registry.example.org", "relay", "relaySuffix", "example.org"},
		{"x.nested.example.org", "relay", "relaySuffix", "nested.example.org"},
		{"WWW.Example.org.", "direct", "directHost", "www.example.org"},
		{"one.example.com", "relay", "relayHost", "one.example.com"},
		{"child.one.example.com", "direct", "default", ""},
		{"api.example.ir", "direct", "directSuffix", "example.ir"},
		{"service.example.ir", "direct", "directSuffix", "example.ir"},
		{"other.ir", "direct", "directSuffix", "ir"},
		{"outsideir.example.com", "direct", "default", ""},
		{"sub.direct.example.org", "direct", "directSuffix", "direct.example.org"},
		{"private.example.org", "deny", "denyHost", "private.example.org"},
		{"x.deep.blocked.example.org", "deny", "denySuffix", "deep.blocked.example.org"},
		{"notblocked.example.org", "relay", "relaySuffix", "example.org"},
		{"dns.example.ir", "protected", "gateway", ""},
		{"abc.probe.dns.example.ir", "protected", "gateway", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := p.decide(tc.name, portal)
			if d.Action != tc.action || d.RuleType != tc.typ || d.Match != tc.match {
				t.Fatalf("decision %+v; expected %s %s %s", d, tc.action, tc.typ, tc.match)
			}
		})
	}
}

func TestPolicyRuleValidation(t *testing.T) {
	portal := "dns.example.ir"
	for _, name := range []string{"*", "*.com", "com", "ir", ".ir", "co.uk", "github.io", "dns.example.ir", "example.ir", "sub.dns.example.ir", "127.0.0.1", "https://example.org", "foo..example.org"} {
		for _, r := range []policySet{{Domains: []string{name}}, {RelayHosts: []string{name}}} {
			if _, err := normalizePolicy(r, portal); err == nil {
				t.Errorf("accepted relay %q", name)
			}
		}
	}
	for _, name := range []string{"*", "localhost", "..ir", "192.0.2.1", "a/b", "https://example.org"} {
		if _, err := normalizePolicy(policySet{DirectSuffixes: []string{name}}, portal); err == nil {
			t.Errorf("accepted invalid direct suffix %q", name)
		}
	}
	for _, name := range []string{"dns.example.ir", "probe.dns.example.ir", ".ir", "example.ir"} {
		if _, err := normalizePolicy(policySet{DenySuffixes: []string{name}}, portal); err == nil {
			t.Errorf("accepted deny against gateway %q", name)
		}
	}
	r, err := normalizePolicy(policySet{DirectSuffixes: []string{".IR", "ir.", "co.uk"}}, portal)
	if err != nil || len(r.DirectSuffixes) != 2 {
		t.Fatalf("literal suffix normalization failed %+v %v", r, err)
	}
}

func TestPolicyEnforcesDNSAndRelayWithoutQueryingBlockedDestinations(t *testing.T) {
	s := fixture()
	tlsHost := "resolver.example.net"
	addr, roots := testTLSListener(t, tlsHost, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(8, 8, 4, 4)}}
		_ = w.WriteMsg(m)
	}))
	s.upstreams = []upstreamConfig{{network: "tcp-tls", address: addr, serverName: tlsHost, roots: roots}}
	s.cache = newDNSCache(8, time.Minute)
	r := policySet{Domains: []string{"example.org"}, RelayHosts: []string{"exact.example.com"}, DirectSuffixes: []string{"direct.example.org"}, DenyHosts: []string{"blocked.example.org"}, DenySuffixes: []string{"bad.example.org"}}
	s.domainMu.Lock()
	s.installRuleIndexLocked(r)
	s.domainMu.Unlock()
	query := func(name string, qtype uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), qtype)
		return s.resolve(q)
	}
	for _, tc := range []struct{ name, ip string }{{"api.example.org", "9.9.9.9"}, {"exact.example.com", "9.9.9.9"}, {"sub.exact.example.com", "8.8.4.4"}, {"sub.direct.example.org", "8.8.4.4"}} {
		m := query(tc.name, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != tc.ip {
			t.Fatalf("wrong DNS decision for %s", tc.name)
		}
	}
	before := s.upstreamAttempts.Load()
	for _, name := range []string{"blocked.example.org", "x.bad.example.org"} {
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX, dns.TypeHTTPS} {
			m := query(name, qt)
			if m.Rcode != dns.RcodeRefused || m.RecursionAvailable || len(m.Answer) != 0 {
				t.Fatal("deny was not a DNS refusal")
			}
		}
		if s.selected(name) {
			t.Fatal("deny still eligible for SNI relay")
		}
		if _, err := s.dialPublic(t.Context(), "tcp", net.JoinHostPort(name, "443")); err == nil {
			t.Fatal("denied SNI dial succeeded")
		}
	}
	if s.upstreamAttempts.Load() != before {
		t.Fatal("blocked name reached upstream")
	}
	if _, err := s.dialPublic(t.Context(), "tcp", "sub.direct.example.org:443"); err == nil {
		t.Fatal("direct rule was relayed")
	}
	// Deny wins even if a prior direct answer remains cached.
	r.DenyHosts = append(r.DenyHosts, "sub.exact.example.com")
	s.domainMu.Lock()
	s.installRuleIndexLocked(r)
	s.domainMu.Unlock()
	if m := query("sub.exact.example.com", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Fatal("cached answer bypassed deny")
	}
}

func TestManagedPolicyDraftHistoryAndLeasePreservation(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	device := addAccessDevice(t, s, admin, "phone", 1)
	ip := netip.MustParseAddr("8.8.4.4")
	if _, ok := s.activateCredential(ip, device.Activation, false); !ok {
		t.Fatal("initial roaming grant failed")
	}
	preview := `{"revision":2,"hostname":"office.ir","rules":{"domains":["office.ir"],"directHosts":[],"relayHosts":[],"directSuffixes":[".ir"],"denyHosts":[],"denySuffixes":[]}}`
	before, _ := os.ReadFile(path)
	w := managedCall(s, admin, "POST", "/policy/preview", preview)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"action":"direct"`) || !strings.Contains(w.Body.String(), `"match":"ir"`) {
		t.Fatalf("draft preview %d %s", w.Code, w.Body.String())
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) || s.management.state.Revision != 2 || s.selected("office.ir") {
		t.Fatal("preview mutated live state")
	}
	if w = managedCall(s, "bad", "POST", "/policy/preview", preview); w.Code != 401 {
		t.Fatal("anonymous preview accepted")
	}
	if w = managedCall(s, admin, "POST", "/policy/preview", `{"revision":1,"hostname":"office.ir"}`); w.Code != 409 {
		t.Fatal("stale preview accepted")
	}
	if w = managedCall(s, admin, "POST", "/policy/preview", `{"revision":2,"hostname":"office.ir","rules":{"domains":["ir"],"directHosts":[],"relayHosts":[],"directSuffixes":[],"denyHosts":[],"denySuffixes":[]}}`); w.Code != 400 {
		t.Fatal("invalid draft accepted")
	}
	// A legacy policy save that omits new fields may not remove advanced rules.
	mustManagement(t, managedCall(s, admin, "PUT", "/policy", `{"revision":2,"domains":["example.org"],"directHosts":[],"relayHosts":["one.example.com"],"directSuffixes":["ir"],"denyHosts":["private.example.org"],"denySuffixes":["blocked.example.org"]}`), 200)
	mustManagement(t, managedCall(s, admin, "PUT", "/policy", `{"revision":3,"domains":["other.example.com"],"directHosts":[]}`), 200)
	if !s.selected("one.example.com") || s.decide("private.example.org").Action != "deny" || !s.allowed(ip) {
		t.Fatal("legacy update changed advanced rules or access")
	}
	s = restartManaged(t, s, path)
	if !s.selected("one.example.com") || s.decide("private.example.org").Action != "deny" || !s.allowed(ip) {
		t.Fatal("policy or lease did not survive service reconstruction")
	}
	w = managedCall(s, admin, "POST", "/policy/history", `{"revision":4,"restoreRevision":2}`)
	if w.Code != 200 {
		t.Fatalf("history load %d", w.Code)
	}
	var result struct {
		Revision uint64
		Rules    policySet
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Rules.Domains == nil || result.Rules.RelayHosts == nil || result.Rules.DenySuffixes == nil {
		t.Fatal("history did not return explicit empty lists")
	}
	if s.management.state.Revision != 4 {
		t.Fatal("history preview mutated revision")
	}
	// Applying a loaded old policy is a new revision, not a rollback of
	// device state. Explicit empty lists clear the advanced rules.
	mustManagement(t, managedCall(s, admin, "PUT", "/policy", `{"revision":4,"domains":[],"directHosts":[],"relayHosts":[],"directSuffixes":[],"denyHosts":[],"denySuffixes":[]}`), 200)
	if s.selected("one.example.com") || s.decide("private.example.org").Action != "direct" || !s.allowed(ip) || !s.validCredential(device.Activation, false) {
		t.Fatal("policy recovery changed access or retained cleared rule")
	}
	for rev := 5; rev < 11; rev++ {
		mustManagement(t, managedCall(s, admin, "PUT", "/policy", fmt.Sprintf(`{"revision":%d,"domains":["rule%d.example.org"],"directHosts":[]}`, rev, rev)), 200)
	}
	if len(s.management.state.PolicyHistory) != maxPolicyHistory {
		t.Fatal("history count not bounded")
	}
}

func TestPolicyHistorySizeBound(t *testing.T) {
	// Synthetic domains and an oversized historical snapshot. Trimming
	// affects only history, never the active routing catalog or devices.
	large := make([]string, 2048)
	for i := range large {
		large[i] = fmt.Sprintf("a%04d.%s.example.org", i, strings.Repeat("x", 63))
	}
	st := managedState{Revision: 2, Domains: large, DirectHosts: []string{}, PolicyHistory: []policySnapshot{{Revision: 1, At: time.Now(), Rules: policySet{Domains: []string{"old.example.org"}, DirectHosts: []string{}}}}}
	h := withPolicyHistory(st, time.Now())
	b, err := json.Marshal(h)
	if err != nil || len(b) > maxPolicyHistoryBytes {
		t.Fatal("history byte bound exceeded")
	}
	if len(st.Domains) != 2048 {
		t.Fatal("active policy trimmed")
	}
}

func TestRelayPolicyChangeDuringLookupPreventsDial(t *testing.T) {
	s := fixture()
	s.domainMu.Lock()
	s.installRuleIndexLocked(policySet{Domains: []string{"example.org"}})
	s.domainMu.Unlock()
	started := make(chan struct{}, 1)
	allow := make(chan struct{})
	// The TLS upstream is an isolated local fixture. No external
	// destination may be dialed after the policy changes.
	addr, roots := testTLSListener(t, "resolver.example.net", dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-allow:
		case <-time.After(2 * time.Second):
		}
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(8, 8, 4, 4)}}
		_ = w.WriteMsg(m)
	}))
	s.upstreams = []upstreamConfig{{network: "tcp-tls", address: addr, serverName: "resolver.example.net", roots: roots}}
	s.cache = newDNSCache(4, time.Minute)
	finished := make(chan error, 1)
	go func() {
		c, e := s.dialPublic(t.Context(), "tcp", "api.example.org:443")
		if c != nil {
			_ = c.Close()
		}
		finished <- e
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(allow)
		t.Fatal("lookup did not begin")
	}
	s.domainMu.Lock()
	s.installRuleIndexLocked(policySet{Domains: []string{"example.org"}, DenyHosts: []string{"api.example.org"}})
	s.domainMu.Unlock()
	close(allow)
	select {
	case err := <-finished:
		if err == nil || err.Error() != "destination policy changed" {
			t.Fatalf("dial not rejected by updated policy: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial was not prevented")
	}
}
