package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func certificate(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, roots
}

type fixture struct {
	mu            sync.Mutex
	counter       int
	probes        map[string]bool
	mark          bool
	premark       bool
	inactive      bool
	wrongResponse bool
	redirect      bool
}

func (f *fixture) answer(q *dns.Msg) *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := new(dns.Msg)
	m.SetRcode(q, dns.RcodeNameError)
	if f.inactive {
		m.Rcode = dns.RcodeRefused
		return m
	}
	if f.mark && len(q.Question) == 1 {
		token := strings.Split(q.Question[0].Name, ".")[0]
		if _, ok := f.probes[token]; ok {
			f.probes[token] = true
		}
	}
	if f.wrongResponse {
		m.Id++
	}
	return m
}
func setupFixture(t *testing.T) (*checker, *fixture) { t.Helper(); return setupFixtureFamily(t, false) }
func setupFixtureFamily(t *testing.T, ipv6 bool) (*checker, *fixture) {
	t.Helper()
	ip, network, packet := "127.0.0.1", "tcp4", "udp4"
	if ipv6 {
		ip, network, packet = "::1", "tcp6", "udp6"
	}
	const host = "dns.example.net"
	cert, roots := certificate(t, host)
	f := &fixture{probes: map[string]bool{}, mark: true}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"hostname": host, "address": "127.0.0.1", "addressIPv6": func() string {
				if ipv6 {
					return "::1"
				}
				return ""
			}()})
		case "/api/access":
			f.mu.Lock()
			v := !f.inactive
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"active": v})
		case "/api/probe":
			f.mu.Lock()
			defer f.mu.Unlock()
			if r.Method == "POST" {
				f.counter++
				token := fmt.Sprintf("%032x", f.counter)
				f.probes[token] = f.premark
				_ = json.NewEncoder(w).Encode(map[string]any{"token": token})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"connected": f.probes[r.URL.Query().Get("token")]})
		default:
			if strings.HasPrefix(r.URL.Path, "/dns-query/") {
				f.mu.Lock()
				redirect := f.redirect
				f.mu.Unlock()
				if redirect {
					http.Redirect(w, r, "https://outside.invalid/sensitive", http.StatusTemporaryRedirect)
					return
				}
				if r.URL.Path != "/dns-query/"+strings.Repeat("a", 64) || r.Method != "POST" || r.Header.Get("Content-Type") != "application/dns-message" {
					http.NotFound(w, r)
					return
				}
				raw, e := io.ReadAll(r.Body)
				q := new(dns.Msg)
				if e != nil || q.Unpack(raw) != nil {
					w.WriteHeader(400)
					return
				}
				m := f.answer(q)
				b, e := m.Pack()
				if e != nil {
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(b)
				return
			}
			http.NotFound(w, r)
		}
	})
	listener, e := net.Listen(network, net.JoinHostPort(ip, "0"))
	if e != nil && ipv6 {
		t.Skip("IPv6 loopback listener unavailable")
	}
	if e != nil {
		t.Fatal(e)
	}
	hs := httptest.NewUnstartedServer(handler)
	_ = hs.Listener.Close()
	hs.Listener = listener
	hs.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	hs.StartTLS()
	t.Cleanup(hs.Close)
	port := func(a net.Addr) string {
		_, p, e := net.SplitHostPort(a.String())
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	udp, e := net.ListenPacket(packet, net.JoinHostPort(ip, "0"))
	if e != nil {
		t.Fatal(e)
	}
	tcp, e := net.Listen(network, net.JoinHostPort(ip, "0"))
	if e != nil {
		t.Fatal(e)
	}
	dot, e := net.Listen(network, net.JoinHostPort(ip, "0"))
	if e != nil {
		t.Fatal(e)
	}
	dnsHandler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(f.answer(q)) })
	for _, s := range []*dns.Server{
		{PacketConn: udp, Net: "udp", Handler: dnsHandler},
		{Listener: tcp, Net: "tcp", Handler: dnsHandler},
		{Listener: tls.NewListener(dot, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), Net: "tcp-tls", Handler: dnsHandler},
	} {
		ready := make(chan struct{})
		s.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = s.ActivateAndServe() }()
		select {
		case <-ready:
		case <-time.After(time.Second):
			t.Fatal("DNS fixture not ready")
		}
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	c := newChecker(settings{host: host, ip: ip, udpPort: port(udp.LocalAddr()), tcpPort: port(tcp.Addr()), dotPort: port(dot.Addr()), httpsPort: port(hs.Listener.Addr()), timeout: time.Second, tlsConfig: &tls.Config{RootCAs: roots}})
	return c, f
}
func TestChecksRealTransports(t *testing.T) {
	c, f := setupFixture(t)
	active, e := c.verifyGateway()
	if e != nil || active == nil || !*active {
		t.Fatalf("invalid gateway status %v", e)
	}
	for _, mode := range []string{"udp", "tcp", "dot", "doh"} {
		r := c.check(mode, strings.Repeat("a", 64), active)
		if r.Status != "pass" {
			t.Fatalf("%s: %+v", mode, r)
		}
	}
	f.mu.Lock()
	n := len(f.probes)
	f.mu.Unlock()
	if n != 4 {
		t.Fatal("expected a unique probe for each transport")
	}
}
func TestProbeFalsePositiveAndTLSFailures(t *testing.T) {
	c, f := setupFixture(t)
	active, e := c.verifyGateway()
	if e != nil {
		t.Fatal(e)
	}
	f.mu.Lock()
	f.mark = false
	f.mu.Unlock()
	if r := c.check("tcp", "", active); r.Status == "pass" || !strings.Contains(r.Detail, "did not observe") {
		t.Fatalf("unmarked probe accepted: %+v", r)
	}
	f.mu.Lock()
	f.mark = true
	f.premark = true
	f.mu.Unlock()
	if r := c.check("tcp", "", active); r.Status == "pass" || !strings.Contains(r.Detail, "already marked") {
		t.Fatal("premarked probe accepted")
	}
	f.mu.Lock()
	f.premark = false
	f.wrongResponse = true
	f.mu.Unlock()
	if r := c.check("doh", strings.Repeat("a", 64), active); r.Status == "pass" {
		t.Fatal("wrong transaction ID accepted")
	}
	f.mu.Lock()
	f.wrongResponse = false
	f.redirect = true
	f.mu.Unlock()
	code := strings.Repeat("a", 64)
	if r := c.check("doh", code, active); r.Status == "pass" || strings.Contains(r.Detail, code) || !strings.Contains(r.Detail, "307") {
		t.Fatalf("unsafe redirect: %+v", r)
	}
	f.mu.Lock()
	f.redirect = false
	f.inactive = true
	f.mu.Unlock()
	inactive := false
	if r := c.check("tcp", "", &inactive); r.Status != "inactive" {
		t.Fatal("inactive network not identified")
	}
	bad := c.cfg
	bad.tlsConfig = nil
	if _, e := newChecker(bad).verifyGateway(); e == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
	// A different expected hostname must not be accepted even with trusted CA.
	bad = c.cfg
	bad.host = "other.example.net"
	if _, e := newChecker(bad).verifyGateway(); e == nil {
		t.Fatal("wrong hostname accepted")
	}
}
func TestCLIRejectsInvalidArgumentsWithoutNetwork(t *testing.T) {
	for _, args := range [][]string{
		{"-host", "https://dns.example.net", "-ip", "127.0.0.1"},
		{"-host", "dns.example.net", "-ip", "bad"},
		{"-host", "dns.example.net", "-ip", "127.0.0.1", "-transports", "doh"},
		{"-host", "dns.example.net", "-ip", "127.0.0.1", "-transports", "tcp,tcp"},
		{"-host", "dns.example.net", "-ip", "127.0.0.1", "-transports", "doh", "-doh-code-stdin"},
	} {
		var out, err bytes.Buffer
		if rc := run(args, strings.NewReader("invalid secret"), &out, &err); rc != 2 || strings.Contains(err.String(), "invalid secret") {
			t.Fatalf("unsafe or unexpected exit %d: %s", rc, err.String())
		}
	}
}

func TestIPv6RealTransports(t *testing.T) {
	c, f := setupFixtureFamily(t, true)
	active, e := c.verifyGateway()
	if e != nil || active == nil || !*active {
		t.Fatalf("IPv6 gateway identity: %v", e)
	}
	for _, mode := range []string{"udp", "tcp", "dot", "doh"} {
		if result := c.check(mode, strings.Repeat("a", 64), active); result.Status != "pass" {
			t.Fatalf("IPv6 %s: %+v", mode, result)
		}
	}
	f.mu.Lock()
	n := len(f.probes)
	f.mu.Unlock()
	if n != 4 {
		t.Fatal("IPv6 unique probes missing")
	}
}
