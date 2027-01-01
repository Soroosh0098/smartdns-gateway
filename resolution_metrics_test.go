package main

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolutionMetricsConcurrent(t *testing.T) {
	var m resolutionMetrics
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.record(4*time.Millisecond, &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeSuccess}})
		}()
	}
	wg.Wait()
	for i := 0; i < 5; i++ {
		m.record(7*time.Second, &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}})
	}
	v := m.snapshot()
	if v.Samples != 105 || v.ServerFailures != 5 || v.P95UpperMillis == nil || *v.P95UpperMillis != 5 || v.P95Overflow {
		t.Fatal(v)
	}
	m.record(7*time.Second, &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeRefused}})
	v = m.snapshot()
	if v.P95UpperMillis != nil || !v.P95Overflow || v.Refused != 1 {
		t.Fatal(v)
	}
}
func TestBoundedResolutionLoad(t *testing.T) {
	s := fixture()
	var feed strings.Builder
	for i := 0; i < 100_000; i++ {
		fmt.Fprintf(&feed, "ad%d.example.org\n", i)
	}
	cat, e := parseAdblock([]byte(feed.String()))
	if e != nil {
		t.Fatal(e)
	}
	s.adblock.Store(mountAdblock(cat, &adblockSettings{Enabled: true}))
	const count = 16000
	var wg sync.WaitGroup
	errors := make(chan string, 32)
	for worker := 0; worker < 32; worker++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < count; i += 32 {
				host, want := "github.com.", dns.RcodeSuccess
				if i%2 == 0 {
					host = fmt.Sprintf("ad%d.example.org.", i)
					want = dns.RcodeNameError
				}
				if got := s.resolve(question(host)); got.Rcode != want {
					errors <- fmt.Sprint(got.Rcode)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		t.Error(e)
	}
	v := s.resolutionSnapshot()
	if v.Samples != count || v.NXDomain != count/2 || s.adblockBlocked.Load() != count/2 || v.ServerFailures != 0 {
		t.Fatal(v)
	}
	t.Logf("synthetic 32-worker, 100000-entry feed, %d completed, avg %.3f ms", v.Samples, v.AverageMillis)
	if v.P95UpperMillis != nil {
		t.Logf("p95 bucket upper bound %d ms", *v.P95UpperMillis)
	}
	// Saturation handling refuses bounded upstream work while cached/policy
	// responses remain available. No sockets or external load used.
	for i := 0; i < cap(s.dnsSlots); i++ {
		s.dnsSlots <- struct{}{}
	}
	if got := s.resolve(question("ordinary.example.net.")); got.Rcode != dns.RcodeServerFailure {
		t.Fatal("saturated upstream not refused")
	}
	if got := s.resolve(question("github.com.")); got.Rcode != dns.RcodeSuccess {
		t.Fatal("policy answer starved")
	}
	if v = s.resolutionSnapshot(); v.Busy != 1 || v.ActiveUpstream != v.UpstreamCapacity {
		t.Fatal(v)
	}
}

func TestConcurrentVerifiedUpstreamFailover(t *testing.T) {
	const name = "resolver.example.net"
	var failed, good atomic.Int32
	a, rootA := testTLSListener(t, name, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		failed.Add(1)
		_ = w.WriteMsg(response(q, dns.RcodeServerFailure))
	}))
	b, rootB := testTLSListener(t, name, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { good.Add(1); _ = w.WriteMsg(answer(q, 60)) }))
	s := fixture()
	s.cache = newDNSCache(256, time.Minute)
	s.upstreams = []upstreamConfig{{network: "tcp-tls", address: a, serverName: name, roots: rootA}, {network: "tcp-tls", address: b, serverName: name, roots: rootB}}
	const count = 240
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < count; i += 16 {
				q := question(fmt.Sprintf("test%d.example.net.", i))
				r := s.resolve(q)
				if r.Rcode != dns.RcodeSuccess || r.Id != q.Id || len(r.Answer) != 1 {
					t.Errorf("query %d failed", i)
				}
			}
		}(worker)
	}
	wg.Wait()
	if failed.Load() != count || good.Load() != count {
		t.Fatal("wrong failover counts", failed.Load(), good.Load())
	}
	for i := 0; i < count; i++ {
		if r := s.resolve(question(fmt.Sprintf("test%d.example.net.", i))); r.Rcode != dns.RcodeSuccess {
			t.Fatal("cache failure")
		}
	}
	if good.Load() != count {
		t.Fatal("unexpected repeat upstream request")
	}
	v := s.resolutionSnapshot()
	if v.Samples != 2*count || v.ServerFailures != 0 || v.Busy != 0 {
		t.Fatal(v)
	}
	t.Logf("verified TLS failover, %d unique queries + %d cache hits, average %.3f ms", count, count, v.AverageMillis)
}
