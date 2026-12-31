package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"strings"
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
		if !publicIP(a) || a == s.ip || localInterfaceIP(a) {
			continue
		}
		c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(a.String(), "443"))
		if err == nil {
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
func (s *service) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	pattern := "/certs/caddy/certificates/*/" + s.domain + "/" + s.domain + ".crt"
	paths, _ := filepath.Glob(pattern)
	for _, p := range paths {
		cert, e := tls.LoadX509KeyPair(p, strings.TrimSuffix(p, ".crt")+".key")
		if e != nil || len(cert.Certificate) == 0 {
			continue
		}
		leaf, e := x509.ParseCertificate(cert.Certificate[0])
		if e == nil && leaf.VerifyHostname(s.domain) == nil && time.Now().After(leaf.NotBefore) && time.Now().Before(leaf.NotAfter) {
			return &cert, nil
		}
	}
	return nil, errors.New("public DNS certificate not ready")
}
