package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestBoundedSourceBudget(t *testing.T) {
	b := new(sourceBudget)
	now := time.Now()
	ip := netip.MustParseAddr("8.8.4.4")
	for i := 0; i < 3; i++ {
		if !b.permit(ip, now, time.Second, 5, 3) {
			t.Fatal("valid grant blocked")
		}
	}
	if b.permit(netip.MustParseAddr("::ffff:8.8.4.4"), now, time.Second, 5, 3) {
		t.Fatal("mapped address bypass")
	}
	for i := 0; i < 2; i++ {
		if !b.permit(netip.MustParseAddr("9.9.9.9"), now, time.Second, 5, 3) {
			t.Fatal("other source denied")
		}
	}
	if b.permit(netip.MustParseAddr("1.1.1.1"), now, time.Second, 5, 3) {
		t.Fatal("global bound ignored")
	}
	if !b.permit(ip, now.Add(time.Second), time.Second, 5, 3) || len(b.counts) != 1 {
		t.Fatal("window counters not reset")
	}
	b = new(sourceBudget)
	var wg sync.WaitGroup
	grants := make(chan bool, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); grants <- b.permit(ip, now, time.Second, 40, 15) }()
	}
	wg.Wait()
	close(grants)
	n := 0
	for g := range grants {
		if g {
			n++
		}
	}
	if n != 15 || len(b.counts) != 1 {
		t.Fatal("concurrent bound failed", n)
	}
}
func TestHTTPReservationsAndPrivacy(t *testing.T) {
	s := fixture()
	admin, _, d := testDevice('e')
	s.adminHash = d.activation
	ip := "8.8.4.4"
	// Deterministic saturated public lane without network load.
	s.httpPublic.window = time.Now()
	s.httpPublic.total = 120
	s.httpPublic.counts = map[netip.Addr]int{}
	req := func(method, path, auth string, b []byte, ctype string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("X-Client-IP", ip)
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	if w := req("GET", "/api/config", "", nil, ""); w.Code != 429 {
		t.Fatal("public limit", w.Code)
	}
	if w := req("GET", "/api/admin/status", "bad", nil, ""); w.Code != 429 {
		t.Fatal("unauth used reserved lane", w.Code)
	}
	q := question("github.com.")
	wire, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	if w := req("POST", "/dns-query/"+strings.Repeat("x", 64), "", wire, "application/dns-message"); w.Code != 429 {
		t.Fatal("invalid DoH used reserved lane", w.Code)
	}
	if w := req("POST", "/dns-query/"+strings.Repeat("b", 64), "", wire, "application/dns-message"); w.Code != 200 {
		t.Fatal("valid DoH starved", w.Code)
	}
	w := req("GET", "/api/admin/status", admin, nil, "")
	if w.Code != 200 {
		t.Fatal("valid admin starved", w.Code)
	}
	var st adminStatus
	if e = json.Unmarshal(w.Body.Bytes(), &st); e != nil || st.HTTPRateLimited != 3 {
		t.Fatal("aggregate counter mismatch", e)
	}
	if strings.Contains(w.Body.String(), ip) || strings.Contains(w.Body.String(), admin) {
		t.Fatal("status exposed private data")
	}
}
func TestActivationProbeAndUnsupportedDoHLimits(t *testing.T) {
	s := fixture()
	ip := netip.MustParseAddr("8.8.4.4")
	req := func(method, path, body, ctype string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Client-IP", ip.String())
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	valid := `{"Code":"` + strings.Repeat("a", 64) + `"}`
	for _, tc := range []struct{ body, ctype string }{{valid + "{}", "application/json"}, {`{"code":"` + strings.Repeat("a", 64) + `","extra":true}`, "application/json"}, {valid, "text/plain"}} {
		if w := req("POST", "/api/activate", tc.body, tc.ctype); w.Code != 403 {
			t.Fatal("invalid activation accepted", w.Code)
		}
	}
	if s.allowed(ip) {
		t.Fatal("malformed activation granted lease")
	}
	for i := 0; i < 9; i++ {
		if w := req("POST", "/api/activate", `{"code":"bad"}`, "application/json"); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	if w := req("POST", "/api/activate", valid, "application/json"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatal("activation budget", w.Code)
	}
	s.activationAttempts.window = time.Now().Add(-time.Minute)
	if w := req("POST", "/api/activate", valid, "application/json; charset=utf-8"); w.Code != 200 {
		t.Fatal("valid JSON activation failed", w.Code)
	}
	s.httpPublic.window = time.Now().Add(-time.Second)
	for i := 0; i < 12; i++ {
		if w := req("POST", "/api/probe", "", ""); w.Code != 200 {
			t.Fatal("probe creation", w.Code)
		}
	}
	if w := req("POST", "/api/probe", "", ""); w.Code != 429 {
		t.Fatal("probe creation limit", w.Code)
	}
	if s.probeRateLimited.Load() != 1 || s.activationRateLimited.Load() != 1 {
		t.Fatal("aggregate counters missing")
	}
	a, dc, device := testDevice('a')
	d := deviceFixture(map[string]deviceCredential{"phone": device})
	ip2 := netip.MustParseAddr("8.8.8.8")
	if ok, grant := d.activateCredential(ip, a, false); !ok || !grant {
		t.Fatal("fixture activation")
	}
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeANY)
	wire, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("POST", "/dns-query/"+dc, bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/dns-message")
	r.Header.Set("X-Client-IP", ip2.String())
	w := httptest.NewRecorder()
	d.api(w, r)
	m := new(dns.Msg)
	if w.Code != 200 || m.Unpack(w.Body.Bytes()) != nil || m.Rcode != dns.RcodeRefused || d.allowed(ip2) || !d.allowed(ip) {
		t.Fatal("unsupported DoH renewed or moved lease", w.Code)
	}
}
func TestCertificateCacheRotationAndExpiry(t *testing.T) {
	host := "dns.example.net"
	now := time.Now()
	cert := func(expiry time.Time) *tls.Certificate {
		return &tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: expiry}}
	}
	a := cert(now.Add(time.Minute))
	b := cert(now.Add(time.Hour))
	other := &tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"wrong.example.net"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}
	var c certificateCache
	loads := 0
	next := a
	load := func() (*tls.Certificate, error) {
		loads++
		if next == nil {
			return nil, fmt.Errorf("temporarily unavailable")
		}
		return next, nil
	}
	if got, e := c.get(now, host, load); e != nil || got != a {
		t.Fatal("initial cert")
	}
	if _, e := c.get(now.Add(time.Second), host, load); e != nil || loads != 1 {
		t.Fatal("cached handshake reload")
	}
	next = b
	if got, e := c.get(now.Add(31*time.Second), host, load); e != nil || got != b || loads != 2 {
		t.Fatal("renewal not picked up")
	}
	next = other
	if got, e := c.get(now.Add(time.Minute+3*time.Second), host, load); e != nil || got != b {
		t.Fatal("valid prior certificate lost")
	}
	if _, e := c.get(now.Add(time.Minute+4*time.Second), host, load); e != nil || loads != 3 {
		t.Fatal("failed refresh not throttled")
	}
	next = nil
	if got, e := c.get(now.Add(2*time.Hour), host, load); e == nil || got != nil {
		t.Fatal("expired cert served")
	}
}
func TestBoundedListenerDropsExcessAndReleases(t *testing.T) {
	l, e := boundedListenLimit("tcp", "127.0.0.1:0", 1)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	first := dial()
	defer first.Close()
	var hold net.Conn
	select {
	case hold = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("first not accepted")
	}
	second := dial()
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = second.Read(make([]byte, 1)); e == nil {
		t.Fatal("excess connection not closed")
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("excess connection was not promptly closed")
	}
	if len(l.(*boundedListener).slots) != 1 {
		t.Fatal("unexpected slots")
	}
	_ = hold.Close()
	_ = hold.Close()
	third := dial()
	defer third.Close()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(time.Second):
		t.Fatal("released slot not reusable")
	}
}

type blockingBody struct {
	started, release chan struct{}
	once             sync.Once
	r                io.Reader
}

func (b *blockingBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started); <-b.release })
	return b.r.Read(p)
}
func (b *blockingBody) Close() error { return nil }
func TestSlowManagementBodyDoesNotBlockSnapshot(t *testing.T) {
	s, token, _ := managedFixture(t, true)
	body := &blockingBody{started: make(chan struct{}), release: make(chan struct{}), r: strings.NewReader(`{"revision":1,"action":"add","id":"slow"}`)}
	r := httptest.NewRequest("POST", "/api/admin/management/device", nil)
	r.Body = body
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	done := make(chan int, 1)
	go func() { w := httptest.NewRecorder(); s.api(w, r); done <- w.Code }()
	select {
	case <-body.started:
	case <-time.After(time.Second):
		t.Fatal("body not read")
	}
	snapshots := make(chan int, 1)
	go func() { snapshots <- managedCall(s, token, "GET", "", "").Code }()
	select {
	case status := <-snapshots:
		if status != 200 {
			t.Errorf("status %d", status)
		}
	case <-time.After(time.Second):
		t.Error("slow body held snapshot lock")
	}
	close(body.release)
	select {
	case status := <-done:
		if status != 200 {
			t.Errorf("mutation status %d", status)
		}
	case <-time.After(time.Second):
		t.Error("mutation stuck")
	}
}
