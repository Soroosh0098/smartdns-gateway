package main

import (
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAdblockOptionalSettingsLifecycle(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	req := func(rev int, enabled bool, exceptions string) *httptest.ResponseRecorder {
		return managedCall(s, admin, "PUT", "/adblock", fmt.Sprintf(`{"revision":%d,"adblock":{"enabled":%t,"exceptions":%s}}`, rev, enabled, exceptions))
	}
	mustManagement(t, req(1, true, `[]`), 409)
	if e := os.WriteFile(path+".adblock.txt", []byte("# synthetic\nads.example.org\ntracker.example.net\nco.uk\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.reloadAdblock(); e != nil {
		t.Fatal(e)
	}
	if a := s.adblockStatus(); a.Entries != 2 || a.Skipped != 1 || a.Enabled {
		t.Fatal("unexpected default or list count", a)
	}
	s.cache = newDNSCache(8, time.Minute)
	q := question("ads.example.org")
	s.cache.put(q, answer(q, 60), time.Now())
	if s.resolve(q).Rcode != dns.RcodeSuccess {
		t.Fatal("disabled adblock changed answer")
	}
	mustManagement(t, req(1, true, `[]`), 200)
	if s.resolve(q).Rcode != dns.RcodeNameError || s.adblockBlocked.Load() != 1 {
		t.Fatal("adblock did not block cached query")
	}
	// Test alias target discovered in cached upstream response.
	alias := question("ordinary.example.com")
	m := answer(alias, 60)
	m.Answer = append([]dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: alias.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "tracker.example.net."}}, m.Answer...)
	s.cache.put(alias, m, time.Now())
	if s.resolve(alias).Rcode != dns.RcodeNameError {
		t.Fatal("CNAME filtering failed")
	}
	mustManagement(t, req(2, true, `["ads.example.org","ordinary.example.com"]`), 200)
	if s.resolve(q).Rcode != dns.RcodeSuccess || s.resolve(alias).Rcode != dns.RcodeSuccess {
		t.Fatal("exception failed")
	}
	// Explicit routing/denial takes precedence over optional filtering.
	s.installRuleIndexLocked(policySet{Domains: []string{"ads.example.org"}, DenyHosts: []string{"tracker.example.net"}})
	if s.resolve(q).Rcode != dns.RcodeSuccess || s.resolve(question("tracker.example.net")).Rcode != dns.RcodeRefused {
		t.Fatal("manual policy precedence changed")
	}
	s = restartManaged(t, s, path)
	if !s.adblockStatus().Enabled || len(s.adblockStatus().Exceptions) != 2 {
		t.Fatal("settings not restored")
	}
	mustManagement(t, req(3, false, `[]`), 200)
	if s.adblockStatus().Enabled {
		t.Fatal("disable failed")
	}
}
func TestAdblockReloadAndPreview(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	if e := os.WriteFile(path+".adblock.txt", []byte("ads.example.org\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.reloadAdblock(); e != nil {
		t.Fatal(e)
	}
	req := `{"revision":1,"adblock":{"enabled":true,"exceptions":[]}}`
	mustManagement(t, managedCall(s, admin, "PUT", "/adblock", req), 200)
	w := managedCall(s, admin, "POST", "/adblock/preview", `{"hostname":"sub.ads.example.org"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"wouldBlock":true`) {
		t.Fatal("preview failed")
	}
	if w = managedCall(s, "bad", "POST", "/adblock/preview", `{"hostname":"ads.example.org"}`); w.Code != 401 {
		t.Fatal("unauthorized preview")
	}
	if e := os.WriteFile(path+".adblock.txt", []byte("https://invalid.example.org/\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.reloadAdblock(); e == nil {
		t.Fatal("invalid reload accepted")
	}
	if s.resolve(question("ads.example.org")).Rcode != dns.RcodeNameError {
		t.Fatal("bad reload changed active snapshot")
	}
	if _, e := parseAdblock([]byte("*.example.org")); e == nil {
		t.Fatal("unexpected wildcard accepted")
	}
	if _, e := parseAdblock([]byte("1.2.3.4")); e == nil {
		t.Fatal("IP input accepted")
	}
}
