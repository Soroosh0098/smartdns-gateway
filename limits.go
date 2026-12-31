package main

import (
	"github.com/inetaf/tcpproxy"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Each lane is independent, so unauthenticated traffic cannot consume the
// authenticated DoH or administrator reservation. Source counters are bounded
// by the global grant budget and discarded on each window rollover.
type sourceBudget struct {
	mu     sync.Mutex
	window time.Time
	total  int
	counts map[netip.Addr]int
}

func (b *sourceBudget) permit(ip netip.Addr, now time.Time, interval time.Duration, global, perSource int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.window.IsZero() || now.Sub(b.window) >= interval || now.Before(b.window) {
		b.window = now
		b.total = 0
		b.counts = make(map[netip.Addr]int)
	}
	ip = ip.Unmap()
	if b.total >= global || b.counts[ip] >= perSource {
		return false
	}
	b.total++
	b.counts[ip]++
	return true
}

type apiLane uint8

const (
	lanePublic apiLane = iota
	laneDoH
	laneAdmin
)

func (s *service) permitAPI(ip netip.Addr, lane apiLane) bool {
	now := time.Now()
	var ok bool
	switch lane {
	case laneDoH:
		ok = s.httpDoH.permit(ip, now, time.Second, 240, 200)
	case laneAdmin:
		ok = s.httpAdmin.permit(ip, now, time.Second, 40, 15)
	default:
		ok = s.httpPublic.permit(ip, now, time.Second, 120, 30)
	}
	if !ok {
		s.httpRateLimited.Add(1)
	}
	return ok
}
func (s *service) permitProbeCreation(ip netip.Addr) bool {
	ok := s.probeCreation.permit(ip, time.Now(), time.Minute, 256, 12)
	if !ok {
		s.probeRateLimited.Add(1)
	}
	return ok
}
func (s *service) permitActivation(ip netip.Addr) bool {
	ok := s.activationAttempts.permit(ip, time.Now(), time.Minute, 128, 12)
	if !ok {
		s.activationRateLimited.Add(1)
	}
	return ok
}

// bound pre-SNI connection count and initial read time, before routing.
type boundedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
func boundedListen(network, address string) (net.Listener, error) {
	return boundedListenLimit(network, address, 256)
}
func boundedListenLimit(network, address string, capacity int) (net.Listener, error) {
	l, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return &boundedListener{Listener: l, slots: make(chan struct{}, capacity)}, nil
}
func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				c.Close()
				<-l.slots
				continue
			}
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}

type portalTarget struct{ target *tcpproxy.DialProxy }

func (p portalTarget) HandleConn(c net.Conn) {
	if err := c.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		c.Close()
		return
	}
	p.target.HandleConn(c)
}
