package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testTLSCertificate(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}
func testTLSListener(t *testing.T, host string, handler dns.Handler) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := testTLSCertificate(t, host)
	l, e := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	srv := &dns.Server{Net: "tcp-tls", Listener: l, Handler: handler, ReadTimeout: time.Second, WriteTimeout: time.Second}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	select {
	case <-ready:
	case e := <-done:
		t.Fatalf("TLS listener: %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("TLS listener did not start")
	}
	t.Cleanup(func() {
		_ = srv.Shutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("TLS listener did not stop")
		}
	})
	return l.Addr().String(), pool
}
func TestEncryptedUpstreamVerificationAndCaching(t *testing.T) {
	const tlsHost = "resolver.example.net"
	var calls atomic.Int32
	addr, roots := testTLSListener(t, tlsHost, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { calls.Add(1); m := answer(q, 90); _ = w.WriteMsg(m) }))
	s := fixture()
	s.cache = newDNSCache(4, time.Minute)
	s.upstreams = []upstreamConfig{{network: "tcp-tls", address: addr, serverName: tlsHost, roots: roots}}
	q := question("ordinary.example.org")
	r := s.resolveContext(context.Background(), q)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("encrypted upstream failed: %v", r)
	}
	q2 := question("ordinary.example.org")
	q2.Id = q.Id + 1
	r = s.resolve(q2)
	if r.Id != q2.Id || len(r.Answer) != 1 || calls.Load() != 1 {
		t.Errorf("cache or transaction ID failed; upstream calls=%d", calls.Load())
	}
	bad := fixture()
	bad.upstreams = []upstreamConfig{{network: "tcp-tls", address: addr, serverName: "wrong.example.net", roots: roots}}
	if r = bad.resolve(q); r.Rcode != dns.RcodeServerFailure {
		t.Error("wrong certificate name accepted")
	}
	if calls.Load() != 1 {
		t.Error("unverified TLS handshake reached DNS handler")
	}
	bad.upstreams = append(bad.upstreams, s.upstreams[0])
	if bad.resolve(q).Rcode != dns.RcodeSuccess || calls.Load() != 2 {
		t.Error("verified TLS failover failed")
	}
}
func TestInboundDoT(t *testing.T) {
	s := fixture()
	addr, pool := testTLSListener(t, domain, s)
	c := &dns.Client{Net: "tcp-tls", TLSConfig: &tls.Config{ServerName: domain, RootCAs: pool, MinVersion: tls.VersionTLS12}, Timeout: time.Second}
	q := question(domain)
	m, _, e := c.Exchange(q, addr)
	if e != nil || m == nil || len(m.Answer) != 1 || m.RecursionAvailable {
		t.Fatalf("DoT bootstrap invalid: %v", e)
	}
	q = question("unlisted.example.org")
	m, _, e = c.Exchange(q, addr)
	if e != nil || m == nil || m.Rcode != dns.RcodeRefused || m.RecursionAvailable {
		t.Fatalf("unauth DoT not refused: %v", e)
	}
}
func TestUpstreamPolicy(t *testing.T) {
	gateway := netip.MustParseAddr("9.9.9.9")
	for _, input := range []string{"tls://8.8.8.8:853", "tls://8.8.8.8:53#dns.google", "tls://dns.google:853#dns.google", "udp://127.0.0.1:53", "udp://9.9.9.9:53", "tls://1.1.1.1:853#one.one.one.one,udp://8.8.8.8:53", "udp://8.8.8.8:53#dns.google", "udp://8.8.8.8:53,udp://8.8.8.8:53"} {
		if _, e := parseUpstreams(input, gateway); e == nil {
			t.Errorf("accepted %s", input)
		}
	}
	u, e := parseUpstreams("", gateway)
	if e != nil || len(u) != 2 || u[0].network != "tcp-tls" {
		t.Error("encrypted default not enforced")
	}
	u, e = parseUpstreams("udp://8.8.8.8:53", gateway)
	if e != nil || u[0].network != "udp" {
		t.Error("explicit plaintext not supported")
	}
}
func TestRelayOnlyUsesAnswerChainPublicIPs(t *testing.T) {
	q := question("allowed.example.org")
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "allowed.example.org.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "target.example.org."}, &dns.A{Hdr: dns.RR_Header{Name: "target.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(8, 8, 4, 4)}, &dns.A{Hdr: dns.RR_Header{Name: "target.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}, &dns.A{Hdr: dns.RR_Header{Name: "unrelated.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(1, 1, 1, 1)}}
	ips := answerIPs(q.Question[0].Name, m)
	if len(ips) != 1 || ips[0].String() != "8.8.4.4" {
		t.Errorf("unexpected relay destinations %v", ips)
	}
}
