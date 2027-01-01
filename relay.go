package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/inetaf/tcpproxy"
	"github.com/miekg/dns"
)

func (s *service) dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil || port != "443" || !s.selected(host) {
		return nil, errors.New("disallowed destination")
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(host), dns.TypeA)
	ips := answerIPs(host, s.forward(ctx, q))
	d := &net.Dialer{Timeout: 5 * time.Second}
	for _, a := range ips {
		if !s.selected(host) {
			return nil, errors.New("destination policy changed")
		}
		if !publicIP(a) || a == s.ip || localInterfaceIP(a) {
			continue
		}
		c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(a.String(), "443"))
		if err == nil {
			if !s.selected(host) {
				_ = c.Close()
				return nil, errors.New("destination policy changed")
			}
			return c, nil
		}
	}
	return nil, errors.New("no permitted destination")
}

type gatedTarget struct {
	s      *service
	target *tcpproxy.DialProxy
}

func (g gatedTarget) HandleConn(c net.Conn) {
	if !g.s.registerRelay(c) {
		_ = c.Close()
		return
	}
	defer g.s.unregisterRelay(c)
	select {
	case g.s.proxySlots <- struct{}{}:
		defer func() { <-g.s.proxySlots }()
	default:
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Minute))
	g.target.HandleConn(c)
}

// Cache successful certificates briefly and negatively cache failed refreshes.
// A temporary certificate file replacement never causes a still-valid cached
// certificate to be discarded, but an expired certificate is never served.
type certificateCache struct {
	mu   sync.Mutex
	cert *tls.Certificate
	next time.Time
}

func validCertAt(cert *tls.Certificate, now time.Time, host string) bool {
	return cert != nil && cert.Leaf != nil && cert.Leaf.VerifyHostname(host) == nil && !now.Before(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter)
}
func (c *certificateCache) get(now time.Time, host string, load func() (*tls.Certificate, error)) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && !validCertAt(c.cert, now, host) {
		c.cert = nil
		c.next = time.Time{}
	}
	if !now.Before(c.next) {
		fresh, e := load()
		if e == nil && validCertAt(fresh, now, host) {
			c.cert = fresh
			c.next = now.Add(30 * time.Second)
		} else {
			c.next = now.Add(2 * time.Second)
		}
	}
	if validCertAt(c.cert, now, host) {
		return c.cert, nil
	}
	return nil, errors.New("public DNS certificate not ready")
}
func (s *service) getCertificate(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := s.domain
	if info != nil && info.ServerName != "" {
		host = canonical(info.ServerName)
	}
	if host == s.domain {
		return s.certCache.get(time.Now(), host, s.loadCertificate)
	}
	if cache := s.aliasCertCaches[host]; cache != nil {
		return cache.get(time.Now(), host, func() (*tls.Certificate, error) { return s.loadCertificateFor(host) })
	}
	return nil, errors.New("unknown gateway certificate hostname")
}
func (s *service) loadCertificate() (*tls.Certificate, error) { return s.loadCertificateFor(s.domain) }
func (s *service) loadCertificateFor(host string) (*tls.Certificate, error) {
	if s.customCertificate {
		cert, key := s.certFile, s.keyFile
		if cert == "" {
			cert = customCertPath
			key = customKeyPath
		}
		return verifyCertificatePair(cert, key, host, nil, time.Now())
	}
	pattern := "/certs/caddy/certificates/*/" + host + "/" + host + ".crt"
	paths, _ := filepath.Glob(pattern)
	for _, p := range paths {
		cert, e := tls.LoadX509KeyPair(p, strings.TrimSuffix(p, ".crt")+".key")
		if e != nil || len(cert.Certificate) == 0 {
			continue
		}
		leaf, e := x509.ParseCertificate(cert.Certificate[0])
		if e == nil {
			cert.Leaf = leaf
			if validCertAt(&cert, time.Now(), host) {
				return &cert, nil
			}
		}
	}
	return nil, errors.New("public DNS certificate not ready")
}
