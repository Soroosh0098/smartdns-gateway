package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDirectHostExactOverride(t *testing.T) {
	s := fixture()
	raw := []byte("github.com\nraw.githubusercontent.com\n")
	if e := s.reloadPolicy(raw, []byte("GITHUB.COM.\nwww.github.com\n")); e != nil {
		t.Fatal(e)
	}
	for _, host := range []string{"github.com", "WWW.github.com."} {
		if s.selected(host) {
			t.Errorf("direct hostname still selected: %s", host)
		}
	}
	for _, host := range []string{"api.github.com", "gist.github.com", "raw.githubusercontent.com"} {
		if !s.selected(host) {
			t.Errorf("other selected hostname unexpectedly direct: %s", host)
		}
	}
	tlsHost := "resolver.example.net"
	addr, roots := testTLSListener(t, tlsHost, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(8, 8, 4, 4)}}
		_ = w.WriteMsg(m)
	}))
	s.upstreams = []upstreamConfig{{network: "tcp-tls", address: addr, serverName: tlsHost, roots: roots}}
	s.cache = newDNSCache(4, time.Minute)
	for _, tc := range []struct{ name, want string }{{"github.com", "8.8.4.4"}, {"www.github.com", "8.8.4.4"}, {"raw.githubusercontent.com", "9.9.9.9"}, {"api.github.com", "9.9.9.9"}} {
		m := s.resolve(question(tc.name))
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != tc.want {
			t.Fatalf("%s: %v", tc.name, m)
		}
	}
}
func TestDirectPolicyAtomicReload(t *testing.T) {
	s := fixture()
	if e := s.reloadPolicy([]byte("github.com\n"), []byte("github.com\n")); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"*.github.com", "com", "dns.example.net", "x.probe.dns.example.net", "127.0.0.1", "a..b.org", "https://github.com", strings.Repeat("x", 256*1024+1)} {
		if e := s.reloadPolicy([]byte("example.org\n"), []byte(bad)); e == nil {
			t.Errorf("invalid exception accepted: %.20s", bad)
		}
		if s.selected("github.com") || !s.selected("api.github.com") || s.selected("example.org") {
			t.Fatal("bad reload changed previous policy")
		}
	}
	if e := s.reloadPolicy([]byte("github.com\n"), nil); e != nil || !s.selected("github.com") {
		t.Fatal("valid empty exception catalog did not restore relay")
	}
}
