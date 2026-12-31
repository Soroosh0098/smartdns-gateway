package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/inetaf/tcpproxy"
	"github.com/miekg/dns"
)

var appLog = log.New(os.Stderr, "smartdns: ", log.LstdFlags)

func run() error {
	cfg, e := loadConfig(os.Getenv)
	if e != nil {
		return e
	}
	ip := cfg.ip
	raw, e := os.ReadFile(cfg.domainsPath)
	if e != nil {
		return errors.New("domain catalog unreadable")
	}
	domains, e := parseDomains(raw, cfg.domain)
	if e != nil {
		return e
	}
	s := makeService(cfg, domains)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-hup:
			}

			raw, e := os.ReadFile(cfg.domainsPath)
			if e == nil {
				e = s.reload(raw)
			}
			if e != nil {
				appLog.Print("domain catalog reload rejected; previous configuration retained")
			}
		}
	}()
	// Public 443 passes the status hostname to Caddy and only authorized SNI to selected upstreams.
	p := &tcpproxy.Proxy{ListenFunc: boundedListen}
	addr := net.JoinHostPort(ip.String(), "443")
	p.AddSNIRoute(addr, s.domain, portalTarget{&tcpproxy.DialProxy{Addr: "127.0.0.1:443", ProxyProtocolVersion: 1, DialTimeout: 3 * time.Second, OnDialError: func(c net.Conn, _ error) { _ = c.Close() }}})
	p.AddSNIRouteFunc(addr, func(_ context.Context, name string) (tcpproxy.Target, bool) {
		name = canonical(name)
		if !s.selected(name) {
			return nil, false
		}
		return gatedTarget{s: s, target: &tcpproxy.DialProxy{Addr: net.JoinHostPort(name, "443"), DialTimeout: 6 * time.Second, DialContext: s.dialPublic, OnDialError: func(c net.Conn, _ error) { _ = c.Close() }}}, true
	})
	if e := p.Start(); e != nil {
		return e
	}
	defer p.Close()
	errCh := make(chan error, 5)
	for _, network := range []string{"udp", "tcp", "tcp-tls"} {
		port := "53"
		var tlsc *tls.Config
		if network == "tcp-tls" {
			port = "853"
			tlsc = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.getCertificate}
		}
		srv := &dns.Server{Addr: net.JoinHostPort(ip.String(), port), Net: network, Handler: s, TLSConfig: tlsc, ReadTimeout: 4 * time.Second, WriteTimeout: 5 * time.Second, MaxTCPQueries: 128, UDPSize: 1232}
		go func() { errCh <- srv.ListenAndServe() }()
	}
	hserver := &http.Server{Addr: "127.0.0.1:8081", Handler: http.HandlerFunc(s.api), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	go func() { errCh <- hserver.ListenAndServe() }()
	go func() { errCh <- p.Wait() }()
	appLog.Print("private DNS, DoT, HTTPS routing and status API started; activation required")
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	select {
	case <-stop.Done():
		return nil
	case err := <-errCh:
		return err
	}
}
func main() {
	log.SetOutput(io.Discard) // tcpproxy logs unmatched connections with client addresses.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println("SmartDNS Gateway v0.1.0-dev")
			return
		case "check-config":
			cfg, err := loadConfig(os.Getenv)
			if err == nil {
				var raw []byte
				raw, err = os.ReadFile(cfg.domainsPath)
				if err == nil {
					_, err = parseDomains(raw, cfg.domain)
				}
			}
			if err != nil {
				appLog.Fatal("configuration invalid")
			}
			fmt.Println("configuration valid")
			return
		default:
			appLog.Fatal("usage: smartdns-gateway [version|check-config]")
		}
	}
	if e := run(); e != nil {
		appLog.Fatal(fmt.Errorf("service stopped: %w", e))
	}
}
