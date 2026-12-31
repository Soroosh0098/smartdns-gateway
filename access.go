package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/netip"
	"sync"
	"time"
)

const probeTTL = time.Minute

type probe struct {
	until time.Time
	seen  bool
}
type lease struct {
	until  time.Time
	window time.Time
	count  int
}
type service struct {
	ip              netip.Addr
	hash            [32]byte
	dohHash         [32]byte
	domain          string
	leaseTTL        time.Duration
	apiWindow       time.Time
	apiCount        int
	domains         []string
	domainMu        sync.RWMutex
	bootstrapWindow time.Time
	bootstrapCount  int
	mu              sync.Mutex
	leases          map[netip.Addr]*lease
	probes          map[string]probe
	dnsSlots        chan struct{}
	proxySlots      chan struct{}
}

var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range forbidden {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
func addrIP(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	h, _, e := net.SplitHostPort(a.String())
	if e != nil {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(h)
	return ip.Unmap()
}
func (s *service) allowed(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.leases[ip]
	return l != nil && time.Now().Before(l.until)
}
func (s *service) permitDNS(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.leases[ip]
	now := time.Now()
	if l == nil || !now.Before(l.until) {
		return false
	}
	if now.Sub(l.window) >= time.Second {
		l.window = now
		l.count = 0
	}
	if l.count >= 200 {
		return false
	}
	l.count++
	return true
}
func (s *service) activate(ip netip.Addr) bool {
	if !publicIP(ip) || ip == s.ip {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := time.Now()
	for k, v := range s.leases {
		if !n.Before(v.until) {
			delete(s.leases, k)
		}
	}
	if l, ok := s.leases[ip]; ok {
		l.until = n.Add(s.leaseTTL)
		return true
	}
	if len(s.leases) >= 128 {
		return false
	}
	s.leases[ip] = &lease{until: n.Add(s.leaseTTL)}
	return true
}
func matchToken(code string, hash [32]byte) bool {
	if len(code) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(code))
	return subtle.ConstantTimeCompare(h[:], hash[:]) == 1
}
