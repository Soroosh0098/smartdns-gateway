package main

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func question(name string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	return q
}
func answer(q *dns.Msg, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(8, 8, 4, 4)}}
	return m
}
func TestCacheTTLAndIsolation(t *testing.T) {
	now := time.Now()
	c := newDNSCache(2, 10*time.Minute)
	q := question("example.org")
	m := answer(q, 10)
	c.put(q, m, now)
	q2 := question("EXAMPLE.org")
	q2.Id = q.Id + 1
	got := c.get(q2, now.Add(3*time.Second))
	if got == nil || got.Id != q2.Id || got.Question[0] != q2.Question[0] || got.Answer[0].Header().Ttl != 7 {
		t.Fatalf("unexpected cached response %v", got)
	}
	got.Answer[0].Header().Ttl = 0
	later := c.get(q2, now.Add(4*time.Second))
	if later == nil || later.Answer[0].Header().Ttl != 6 {
		t.Fatal("cache hit mutated stored response")
	}
	if c.get(q, now.Add(10*time.Second)) != nil {
		t.Error("served expired response")
	}
	c.put(q, m, now)
	q2.CheckingDisabled = true
	if c.get(q2, now) != nil {
		t.Error("CD variant shared cache")
	}
	q2.CheckingDisabled = false
	q2.SetEdns0(1232, true)
	if c.get(q2, now) != nil {
		t.Error("DO variant shared cache")
	}
	q2 = question("example.org")
	q2.AuthenticatedData = true
	if c.get(q2, now) != nil {
		t.Error("AD variant shared cache")
	}
}
func TestCacheNegativeAndBounded(t *testing.T) {
	now := time.Now()
	c := newDNSCache(2, 10*time.Minute)
	q := question("missing.example.org")
	m := new(dns.Msg)
	m.SetRcode(q, dns.RcodeNameError)
	m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 600}, Ns: "ns.example.org.", Mbox: "hostmaster.example.org.", Minttl: 30}}
	c.put(q, m, now)
	got := c.get(q, now.Add(5*time.Second))
	if got == nil || got.Ns[0].Header().Ttl != 25 {
		t.Fatal("negative TTL not capped/aged")
	}
	if c.get(q, now.Add(30*time.Second)) != nil {
		t.Error("negative response survived TTL")
	}
	m.Ns = nil
	c.put(q, m, now)
	if c.get(q, now) != nil {
		t.Error("negative without SOA cached")
	}
	zero := answer(q, 0)
	c.put(q, zero, now)
	if c.get(q, now) != nil {
		t.Error("zero TTL cached")
	}
	err := answer(q, 10)
	err.Rcode = dns.RcodeServerFailure
	c.put(q, err, now)
	if c.get(q, now) != nil {
		t.Error("SERVFAIL cached")
	}
	tr := answer(q, 10)
	tr.Truncated = true
	c.put(q, tr, now)
	if c.get(q, now) != nil {
		t.Error("truncated response cached")
	}
	q1, q2, q3 := question("one.example.org"), question("two.example.org"), question("three.example.org")
	for _, x := range []*dns.Msg{q1, q2} {
		c.put(x, answer(x, 100), now)
	}
	_ = c.get(q1, now)
	c.put(q3, answer(q3, 100), now)
	if c.get(q2, now) != nil || c.get(q1, now) == nil || len(c.entries) != 2 {
		t.Error("LRU not enforced")
	}
}
