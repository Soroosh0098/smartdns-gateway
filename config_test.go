package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func validEnv() map[string]string {
	a, b := sha256.Sum256([]byte("test activation")), sha256.Sum256([]byte("test doh"))
	return map[string]string{"PUBLIC_IP": "9.9.9.9", "PUBLIC_HOSTNAME": "dns.example.net", "ACTIVATION_SHA256": hex.EncodeToString(a[:]), "DOH_SHA256": hex.EncodeToString(b[:])}
}
func TestConfig(t *testing.T) {
	for _, tc := range []struct{ key, val string }{
		{"PUBLIC_IP", "127.0.0.1"}, {"PUBLIC_IP", "203.0.113.1"}, {"PUBLIC_HOSTNAME", "bad/host"}, {"PUBLIC_HOSTNAME", "co.uk"}, {"PUBLIC_HOSTNAME", "a..example.net"}, {"DOH_SHA256", ""}, {"ACTIVATION_SHA256", "invalid"}, {"LEASE_TTL", "25h"},
	} {
		t.Run(tc.key+"_"+tc.val, func(t *testing.T) {
			e := validEnv()
			e[tc.key] = tc.val
			if _, err := loadConfig(func(k string) string { return e[k] }); err == nil {
				t.Error("accepted invalid configuration")
			}
		})
	}
	e := validEnv()
	e["LEASE_TTL"] = "2h"
	c, err := loadConfig(func(k string) string { return e[k] })
	if err != nil || c.leaseTTL != 2*time.Hour {
		t.Fatalf("config rejected: %v", err)
	}
	e["DOH_SHA256"] = e["ACTIVATION_SHA256"]
	if _, err := loadConfig(func(k string) string { return e[k] }); err == nil {
		t.Error("shared credential accepted")
	}
}
func TestCatalogSafety(t *testing.T) {
	for _, d := range []string{"co.uk", "com", "dns.example.net", "example.net", "sub.dns.example.net", "bad..example.com", "*.example.org", "127.0.0.1"} {
		if _, err := parseDomains([]byte(d), domain); err == nil {
			t.Errorf("accepted %q", d)
		}
	}
	if d, err := parseDomains([]byte("# empty by default\n"), domain); err != nil || len(d) != 0 {
		t.Errorf("empty catalog: %v %v", d, err)
	}
}
func TestDoHCredentialSeparate(t *testing.T) {
	s := fixture()
	for _, tc := range []struct {
		code   string
		status int
	}{{strings.Repeat("a", 64), 404}, {strings.Repeat("b", 64), 400}} {
		r := httptest.NewRequest("GET", "/dns-query/"+tc.code, nil)
		r.Header.Set("X-Client-IP", "8.8.4.4")
		w := httptest.NewRecorder()
		s.api(w, r)
		if w.Code != tc.status {
			t.Errorf("status = %d, want %d", w.Code, tc.status)
		}
		if len(s.leases) != 0 {
			t.Error("invalid DoH request activated a lease")
		}
	}
}
func TestSyntheticADClear(t *testing.T) {
	s := fixture()
	q := new(dns.Msg)
	q.SetQuestion("github.com.", dns.TypeA)
	q.AuthenticatedData = true
	if s.resolve(q).AuthenticatedData {
		t.Error("rewritten answer claims DNSSEC validation")
	}
}
func TestPortalConfig(t *testing.T) {
	s := fixture()
	r := httptest.NewRequest("GET", "/api/config", nil)
	w := httptest.NewRecorder()
	s.api(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), domain) || strings.Contains(w.Body.String(), strings.Repeat("a", 64)) {
		t.Error("unexpected public config")
	}
}
