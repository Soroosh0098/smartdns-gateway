package main

import (
	"crypto/sha256"
	"github.com/miekg/dns"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const domain = "dns.example.net"

func fixture() *service {
	return makeService(config{ip: netip.MustParseAddr("9.9.9.9"), domain: domain, activationHash: sha256.Sum256([]byte(strings.Repeat("a", 64))), dohHash: sha256.Sum256([]byte(strings.Repeat("b", 64))), leaseTTL: 6 * time.Hour}, []string{"docker.io", "github.com"})
}
func TestACL(t *testing.T) {
	s := fixture()
	ip := netip.MustParseAddr("8.8.4.4")
	if s.allowed(ip) || s.permitDNS(ip) {
		t.Fatal("unactivated allowed")
	}
	if _, ok := s.activateCredential(netip.MustParseAddr("127.0.0.1"), strings.Repeat("a", 64), false); ok {
		t.Fatal("loopback activation")
	}
	if _, ok := s.activateCredential(ip, strings.Repeat("a", 64), false); !ok || !s.permitDNS(ip) {
		t.Fatal("valid activation failed")
	}
	s.leases[ip].until = time.Now().Add(-time.Second)
	if s.allowed(ip) || s.permitDNS(ip) {
		t.Fatal("expired allowed")
	}
}
func TestSelected(t *testing.T) {
	s := fixture()
	for _, tc := range []struct {
		name string
		want bool
	}{{"registry-1.docker.io.", true}, {"github.com", true}, {"evilgithub.com", false}, {"github.com.evil.example", false}, {"net", false}} {
		t.Run(tc.name, func(t *testing.T) {
			if s.selected(tc.name) != tc.want {
				t.Fatal("domain mismatch")
			}
		})
	}
}
func TestRewrite(t *testing.T) {
	s := fixture()
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		q := new(dns.Msg)
		q.SetQuestion("registry-1.docker.io.", qt)
		r := s.resolve(q)
		if r.Rcode != dns.RcodeSuccess {
			t.Fatal(r)
		}
		if qt == dns.TypeA {
			if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
				t.Fatal(r)
			}
		} else if len(r.Answer) != 0 {
			t.Fatal("unexpected answer")
		}
	}
}
func TestProbe(t *testing.T) {
	s := fixture()
	token, e := s.newProbe()
	if e != nil || s.probeSeen(token, false) {
		t.Fatal("initial")
	}
	q := new(dns.Msg)
	q.SetQuestion(token+".probe."+domain+".", dns.TypeA)
	r := s.resolve(q)
	if r.Rcode != dns.RcodeNameError || !s.probeSeen(token, false) {
		t.Fatal("probe not seen")
	}
}
func TestActivateAPI(t *testing.T) {
	s := fixture()
	for _, tc := range []struct {
		name, code, ip string
		status         int
	}{{"wrong", "wrong", "8.8.4.4", 403}, {"valid", strings.Repeat("a", 64), "8.8.4.4", 200}, {"local", strings.Repeat("a", 64), "127.0.0.1", 429}} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/activate", strings.NewReader("{\"code\":\""+tc.code+"\"}"))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Client-IP", tc.ip)
			w := httptest.NewRecorder()
			s.api(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d", w.Code)
			}
		})
	}
}
func TestPublicIP(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.1.2", "192.0.2.1", "239.3.2.1", "172.16.5.1", "::1", "fc00::1"} {
		if publicIP(netip.MustParseAddr(a)) {
			t.Fatal(a)
		}
	}
	if !publicIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public blocked")
	}
}

func TestBootstrapPortal(t *testing.T) {
	s := fixture()
	q := new(dns.Msg)
	q.SetQuestion(domain+".", dns.TypeA)
	r := s.bootstrapResponse(q)
	if r == nil || r.RecursionAvailable || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
		t.Fatal("portal bootstrap failed")
	}
	q.SetQuestion("registry-1.docker.io.", dns.TypeA)
	if s.bootstrapResponse(q) != nil {
		t.Fatal("unactivated nonportal DNS allowed")
	}
	q.SetQuestion(domain+".", dns.TypeANY)
	if s.bootstrapResponse(q) != nil {
		t.Fatal("ANY bootstrap allowed")
	}
	for i := 0; i < 20; i++ {
		if !s.permitBootstrap() {
			t.Fatal("unexpected limit")
		}
	}
	if s.permitBootstrap() {
		t.Fatal("bootstrap rate limit failed")
	}
}
func TestReloadPreservesAccess(t *testing.T) {
	s := fixture()
	ip := netip.MustParseAddr("8.8.4.4")
	if _, ok := s.activateCredential(ip, strings.Repeat("a", 64), false); !ok {
		t.Fatal("activation")
	}
	if e := s.reload([]byte("claude.com\nantigravity.google\nclaude.com\n")); e != nil {
		t.Fatal(e)
	}
	if !s.allowed(ip) || !s.selected("www.claude.com") || s.selected("docker.io") {
		t.Fatal("new list not applied or lease lost")
	}
	if e := s.reload([]byte("net\n")); e == nil {
		t.Fatal("invalid configuration accepted")
	}
	if !s.selected("claude.com") || !s.allowed(ip) {
		t.Fatal("valid config not preserved")
	}
}
