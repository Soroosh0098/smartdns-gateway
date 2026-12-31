package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// No external DNS traffic or public ports: exercise real TCP and UDP sockets on loopback.
func TestDNSListeners(t *testing.T) {
	s := fixture()
	for _, network := range []string{"tcp", "udp", "tcp-tls"} {
		t.Run(network, func(t *testing.T) {
			srv := &dns.Server{Net: network, Handler: s, ReadTimeout: time.Second, WriteTimeout: time.Second}
			var addr string
			var clientTLS *tls.Config
			if network != "udp" {
				l, err := boundedListenLimit("tcp", "127.0.0.1:0", 4)
				if err != nil {
					t.Fatal(err)
				}
				if network == "tcp-tls" {
					cert, roots := testTLSCertificate(t, domain)
					srv.Listener = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
					clientTLS = &tls.Config{RootCAs: roots, ServerName: domain, MinVersion: tls.VersionTLS12}
				} else {
					srv.Listener = l
				}
				addr = l.Addr().String()
			} else {
				c, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				srv.PacketConn = c
				addr = c.LocalAddr().String()
			}
			started := make(chan struct{})
			srv.NotifyStartedFunc = func() { close(started) }
			done := make(chan error, 1)
			go func() { done <- srv.ActivateAndServe() }()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("start: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("listener did not start")
			}
			t.Cleanup(func() {
				_ = srv.Shutdown()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("listener did not stop")
				}
			})
			q := new(dns.Msg)
			q.SetQuestion(domain+".", dns.TypeA)
			c := &dns.Client{Net: network, Timeout: 300 * time.Millisecond, TLSConfig: clientTLS}
			m, _, err := c.Exchange(q, addr)
			if err != nil || m == nil || len(m.Answer) != 1 || m.RecursionAvailable {
				t.Fatalf("bootstrap response invalid: %v", err)
			}
			q.SetQuestion("unlisted.example.org.", dns.TypeA)
			m, _, err = c.Exchange(q, addr)
			if network != "udp" {
				if err != nil || m == nil || m.Rcode != dns.RcodeRefused {
					t.Errorf("unauth TCP not refused: %v", err)
				}
			} else if err == nil || m != nil {
				t.Error("unauth UDP returned an answer")
			}
		})
	}
}

func TestDoHValidWireMessage(t *testing.T) {
	s := fixture()
	q := new(dns.Msg)
	q.SetQuestion("github.com.", dns.TypeA)
	packet, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			path := "/dns-query/" + strings.Repeat("b", 64)
			var r *http.Request
			if method == "GET" {
				r = httptest.NewRequest(method, path+"?dns="+base64.RawURLEncoding.EncodeToString(packet), nil)
			} else {
				r = httptest.NewRequest(method, path, bytes.NewReader(packet))
				r.Header.Set("Content-Type", "application/dns-message")
			}
			r.Header.Set("X-Client-IP", "8.8.4.4")
			w := httptest.NewRecorder()
			s.api(w, r)
			if w.Code != 200 || w.Header().Get("Content-Type") != "application/dns-message" {
				t.Fatalf("DoH returned %d", w.Code)
			}
			m := new(dns.Msg)
			if err = m.Unpack(w.Body.Bytes()); err != nil || len(m.Answer) != 1 {
				t.Fatalf("invalid wire answer: %v", err)
			}
			if m.Id != q.Id || m.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
				t.Error("unexpected answer")
			}
		})
	}
}
