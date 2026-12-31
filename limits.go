package main

import (
	"github.com/inetaf/tcpproxy"
	"net"
	"sync"
	"time"
)

func (s *service) permitAPI() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.apiWindow) >= time.Second {
		s.apiWindow = now
		s.apiCount = 0
	}
	if s.apiCount >= 240 {
		return false
	}
	s.apiCount++
	return true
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
	l, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return &boundedListener{Listener: l, slots: make(chan struct{}, 256)}, nil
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
