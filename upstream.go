package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const defaultUpstreams = "tls://1.1.1.1:853#one.one.one.one,tls://8.8.8.8:853#dns.google"

type upstreamConfig struct {
	network, address, serverName string
	roots                        *x509.CertPool
}

// Explicit IP endpoints avoid resolver recursion. TLS names are used for certificate verification.
// A mixed encrypted/plaintext configuration is rejected to avoid accidental downgrade.
func parseUpstreams(value string, gateway netip.Addr) ([]upstreamConfig, error) {
	if value == "" {
		value = defaultUpstreams
	}
	parts := strings.Split(value, ",")
	if len(parts) < 1 || len(parts) > 4 {
		return nil, errors.New("configure 1 to 4 upstreams")
	}
	result := make([]upstreamConfig, 0, len(parts))
	seen := map[string]bool{}
	mode := ""
	for _, raw := range parts {
		u, e := url.Parse(strings.TrimSpace(raw))
		if e != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Opaque != "" {
			return nil, errors.New("invalid upstream URL")
		}
		addr, e := netip.ParseAddrPort(u.Host)
		if e != nil || !addr.Addr().Is4() || !publicIP(addr.Addr()) || addr.Addr() == gateway {
			return nil, errors.New("upstream must be a public IPv4 endpoint distinct from this gateway")
		}
		if mode != "" && mode != u.Scheme {
			return nil, errors.New("cannot mix encrypted and plaintext upstreams")
		}
		mode = u.Scheme
		config := upstreamConfig{address: addr.String()}
		switch mode {
		case "tls":
			if addr.Port() != 853 || !validHostname(canonical(u.Fragment)) {
				return nil, errors.New("TLS upstream requires port 853 and a certificate hostname")
			}
			config.network = "tcp-tls"
			config.serverName = canonical(u.Fragment)
		case "udp":
			if addr.Port() != 53 || u.Fragment != "" {
				return nil, errors.New("UDP upstream requires port 53 and no TLS hostname")
			}
			config.network = "udp"
		default:
			return nil, errors.New("upstream scheme must be tls or udp")
		}
		key := config.network + ":" + config.address + ":" + config.serverName
		if seen[key] {
			return nil, errors.New("duplicate upstream")
		}
		seen[key] = true
		result = append(result, config)
	}
	return result, nil
}
func replyFor(q, m *dns.Msg) *dns.Msg {
	m.Id = q.Id
	m.Question = append([]dns.Question(nil), q.Question...)
	m.RecursionDesired = q.RecursionDesired
	if q.IsEdns0() == nil {
		extra := m.Extra[:0]
		for _, rr := range m.Extra {
			if _, ok := rr.(*dns.OPT); !ok {
				extra = append(extra, rr)
			}
		}
		m.Extra = extra
	}
	return m
}
func matchesUpstream(q, m *dns.Msg) bool {
	if m == nil || !m.Response || m.Opcode != dns.OpcodeQuery || m.Id != q.Id || len(m.Question) != 1 {
		return false
	}
	a, b := q.Question[0], m.Question[0]
	return canonical(a.Name) == canonical(b.Name) && a.Qtype == b.Qtype && a.Qclass == b.Qclass
}
func (s *service) forward(ctx context.Context, q *dns.Msg) *dns.Msg {
	if m := s.cache.get(q, time.Now()); m != nil {
		return m
	}
	select {
	case s.dnsSlots <- struct{}{}:
		defer func() { <-s.dnsSlots }()
	default:
		s.dnsBusy.Add(1)
		return response(q, dns.RcodeServerFailure)
	}
	question := q.Question[0]
	up := new(dns.Msg)
	up.SetQuestion(question.Name, question.Qtype)
	up.Question[0].Qclass = question.Qclass
	up.RecursionDesired = true
	up.CheckingDisabled = q.CheckingDisabled
	up.AuthenticatedData = q.AuthenticatedData
	do := false
	if opt := q.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	up.SetEdns0(1232, do)
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	for i, u := range s.upstreams {
		started := time.Now()
		s.upstreamAttempt(i)
		s.upstreamAttempts.Add(1)
		req, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		client := &dns.Client{Net: u.network, Timeout: 2 * time.Second, UDPSize: 1232}
		if u.network == "tcp-tls" {
			client.TLSConfig = &tls.Config{ServerName: u.serverName, MinVersion: tls.VersionTLS12, RootCAs: u.roots}
		}
		m, _, err := client.ExchangeContext(req, up, u.address)
		if err == nil && matchesUpstream(up, m) && m.Truncated && u.network == "udp" {
			client.Net = "tcp"
			m, _, err = client.ExchangeContext(req, up, u.address)
		}
		cancel()
		if err != nil || !matchesUpstream(up, m) || m.Truncated || m.Rcode == dns.RcodeServerFailure || m.Rcode == dns.RcodeRefused {
			s.upstreamFailures.Add(1)
			s.upstreamResult(i, time.Since(started), false)
			continue
		}
		s.upstreamSuccesses.Add(1)
		s.upstreamResult(i, time.Since(started), true)
		s.cache.put(q, m, time.Now())
		return replyFor(q, m)
	}
	return response(q, dns.RcodeServerFailure)
}

// Only A records in the answer's CNAME chain can become relay destinations.
func answerIPs(host string, m *dns.Msg) []netip.Addr {
	if m == nil || m.Rcode != dns.RcodeSuccess {
		return nil
	}
	names := map[string]bool{canonical(host): true}
	for i := 0; i < 16; i++ {
		changed := false
		for _, r := range m.Answer {
			if c, ok := r.(*dns.CNAME); ok && names[canonical(c.Hdr.Name)] && !names[canonical(c.Target)] {
				names[canonical(c.Target)] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	var result []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, r := range m.Answer {
		if a, ok := r.(*dns.A); ok && names[canonical(a.Hdr.Name)] {
			ip, ok := netip.AddrFromSlice(a.A)
			ip = ip.Unmap()
			if ok && publicIP(ip) && !seen[ip] {
				seen[ip] = true
				result = append(result, ip)
			}
		}
	}
	return result
}
func localInterfaceIP(ip netip.Addr) bool {
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return true
	}
	for _, a := range addrs {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}
