package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func response(q *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(q, rcode)
	m.RecursionAvailable = true
	m.AuthenticatedData = false
	return m
}
func supportedQuestion(q *dns.Msg) bool {
	if q == nil || q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return false
	}
	question := q.Question[0]
	return question.Qclass == dns.ClassINET && question.Qtype != dns.TypeAXFR && question.Qtype != dns.TypeIXFR && question.Qtype != dns.TypeANY
}
func (s *service) resolve(q *dns.Msg) *dns.Msg { return s.resolveContext(context.Background(), q) }
func (s *service) resolveContext(ctx context.Context, q *dns.Msg) *dns.Msg {
	return s.resolveFrom(ctx, q, netip.Addr{})
}
func (s *service) resolveFrom(ctx context.Context, q *dns.Msg, source netip.Addr) (result *dns.Msg) {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return response(q, dns.RcodeFormatError)
	}
	s.queries.Add(1)
	started := time.Now()
	defer func() { s.resolution.record(time.Since(started), result) }()
	question := q.Question[0]
	if !supportedQuestion(q) {
		return response(q, dns.RcodeRefused)
	}
	name := canonical(question.Name)
	if token, matched := s.probeHost(name); matched {
		if len(token) == 32 && !strings.Contains(token, ".") {
			s.probeSeen(token, true)
		}
		return response(q, dns.RcodeNameError)
	}
	decision := s.decide(name)
	if decision.Action == "deny" {
		m := response(q, dns.RcodeRefused)
		m.RecursionAvailable = false
		return m
	}
	filter := s.adblockFor(name, decision)
	if filter != nil && filter.blocked(name) {
		s.adblockBlocked.Add(1)
		return response(q, dns.RcodeNameError)
	}
	if decision.Action == "relay" {
		switch question.Qtype {
		case dns.TypeA:
			if source.Is6() && !source.Is4In6() && s.ip6.IsValid() {
				return response(q, dns.RcodeSuccess)
			}
			m := response(q, dns.RcodeSuccess)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP(s.ip.AsSlice())}}
			return m
		case dns.TypeAAAA:
			if source.Is6() && !source.Is4In6() && s.ip6.IsValid() {
				m := response(q, dns.RcodeSuccess)
				m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.IP(s.ip6.AsSlice())}}
				return m
			}
			return response(q, dns.RcodeSuccess)
		case dns.TypeHTTPS, dns.TypeSVCB:
			return response(q, dns.RcodeSuccess)
		}
	}
	result = s.forward(ctx, q)
	if s.adblockAlias(filter, result) {
		s.adblockBlocked.Add(1)
		return response(q, dns.RcodeNameError)
	}
	return result
}

// Bootstrap provides only the portal's own public address before activation.
func (s *service) bootstrapResponse(q *dns.Msg) *dns.Msg {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return nil
	}
	question := q.Question[0]
	if question.Qclass != dns.ClassINET || !s.portalHost(question.Name) {
		return nil
	}
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA && question.Qtype != dns.TypeHTTPS && question.Qtype != dns.TypeSVCB {
		return nil
	}
	m := response(q, dns.RcodeSuccess)
	m.RecursionAvailable = false
	m.Compress = true
	if question.Qtype == dns.TypeAAAA && s.ip6.IsValid() {
		m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.IP(s.ip6.AsSlice())}}
	}
	if question.Qtype == dns.TypeA {
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP(s.ip.AsSlice())}}
	}
	return m
}
func (s *service) permitBootstrap() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.bootstrapWindow) >= time.Second {
		s.bootstrapWindow = now
		s.bootstrapCount = 0
	}
	if s.bootstrapCount >= 20 {
		return false
	}
	s.bootstrapCount++
	return true
}

func (s *service) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	if !s.permitDNS(addrIP(w.RemoteAddr())) {
		if m := s.bootstrapResponse(q); m != nil && s.permitBootstrap() {
			_ = w.WriteMsg(m)
			return
		}
		// Drop unauthorized UDP instead of creating a public amplification endpoint.
		if w.RemoteAddr().Network() != "udp" {
			m := response(q, dns.RcodeRefused)
			m.RecursionAvailable = false
			_ = w.WriteMsg(m)
			_ = w.Close()
		}
		return
	}
	m := s.resolveFrom(context.Background(), q, addrIP(w.RemoteAddr()))
	if w.RemoteAddr().Network() == "udp" {
		size := uint16(512)
		if e := q.IsEdns0(); e != nil && e.UDPSize() > size {
			size = e.UDPSize()
		}
		if size > 1232 {
			size = 1232
		}
		m.Truncate(int(size))
	}
	_ = w.WriteMsg(m)
}
