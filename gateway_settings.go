package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	customCertPath = "/custom-tls/fullchain.pem"
	customKeyPath  = "/custom-tls/key.pem"
)

type certificateSummary struct {
	State   string     `json:"state"`
	Issuer  string     `json:"issuer,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
}

func summarizeCertificate(cert *tls.Certificate, host string, now time.Time) certificateSummary {
	if !validCertAt(cert, now, host) {
		return certificateSummary{State: "unavailable"}
	}
	expires := cert.Leaf.NotAfter.UTC()
	state := "valid"
	if expires.Sub(now) <= 30*24*time.Hour {
		state = "expiring"
	}
	return certificateSummary{State: state, Issuer: cert.Leaf.Issuer.CommonName, Expires: &expires}
}

func (s *service) gatewaySettingsAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/admin/gateway" {
		now := time.Now()
		cert, _ := s.certCache.get(now, s.domain, s.loadCertificate)
		mode := "automatic"
		if s.customCertificate {
			mode = "custom"
		}
		jsonReply(w, 200, map[string]any{"certificateMode": mode, "hostname": s.domain, "address": s.ip.String(), "aliases": s.aliases, "addressIPv6": func() string {
			if s.ip6.IsValid() {
				return s.ip6.String()
			}
			return ""
		}(), "certificate": summarizeCertificate(cert, s.domain, now), "mode": func() string {
			if s.dashboardReady() {
				return "dashboard"
			}
			return "operator"
		}(), "managed": s.management != nil})
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/api/admin/gateway/preview" {
		http.Error(w, "method not allowed", 405)
		return
	}
	if s.management == nil {
		http.NotFound(w, r)
		return
	}
	// Read-only candidate preview. No DNS queries, outbound connections,
	// writes, certificate issuance, or access to user-supplied paths.
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON required", 415)
		return
	}
	if !s.policyPreviews.permit(clientIP(r), time.Now(), time.Minute, 120, 30) {
		http.Error(w, "rate limit", 429)
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
		Revision uint64 `json:"revision"`
	}
	if decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	host := canonical(strings.TrimSpace(req.Hostname))
	if !validHostname(host) || publicSuffix(host) {
		http.Error(w, "invalid gateway hostname", 400)
		return
	}
	m := s.management
	m.mu.Lock()
	st := m.state
	m.mu.Unlock()
	if req.Revision != st.Revision {
		http.Error(w, "revision conflict; refresh", 409)
		return
	}
	// Revalidate the committed current and historical policies against the
	// prospective protected hostname, without changing either.
	_, err := normalizePolicy(st.ruleSet(), host)
	if err == nil {
		_, err = normalizeHistory(st.PolicyHistory, host, st.Revision)
	}
	compatible := err == nil
	jsonReply(w, 200, map[string]any{"hostname": host, "address": s.ip.String(), "revision": st.Revision, "policyCompatible": compatible, "changed": host != s.domain, "dnsVerified": false, "certificateVerified": false, "applied": false})
}

// verifyCertificatePair validates a staged certificate against the expected
// hostname, time, matching private key, and the operator's trusted roots.
func verifyCertificatePair(certFile, keyFile, host string, roots *x509.CertPool, now time.Time) (*tls.Certificate, error) {
	cert, e := tls.LoadX509KeyPair(certFile, keyFile)
	if e != nil || len(cert.Certificate) == 0 {
		return nil, errors.New("certificate/key invalid or mismatched")
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return nil, errors.New("certificate leaf invalid")
	}
	cert.Leaf = leaf
	chain := x509.NewCertPool()
	for _, raw := range cert.Certificate[1:] {
		c, e := x509.ParseCertificate(raw)
		if e != nil {
			return nil, errors.New("certificate chain invalid")
		}
		chain.AddCert(c)
	}
	if _, e = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: chain, CurrentTime: now}); e != nil {
		return nil, errors.New("certificate hostname, validity or trust chain verification failed")
	}
	return &cert, nil
}

// gatewayCheck is a local operator-only preflight. The existing config
// validator runs with the proposed hostname before this command is used.
func gatewayCheck(args []string, out io.Writer) error {
	if len(args) != 2 && len(args) != 4 {
		return errors.New("usage: gateway-check HOSTNAME PUBLIC_IPV4 [CERT_PEM KEY_PEM]")
	}
	host := canonical(strings.TrimSpace(args[0]))
	ip, e := netip.ParseAddr(args[1])
	if !validHostname(host) || publicSuffix(host) || e != nil || !publicIP(ip) || !ip.Is4() {
		return errors.New("invalid gateway hostname or public IPv4")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	addresses, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if e != nil || len(addresses) == 0 {
		return errors.New("DNS lookup failed")
	}
	for _, addr := range addresses {
		if addr.Unmap() != ip {
			return errors.New("DNS addresses do not exclusively match gateway IPv4 (check proxy/AAAA records)")
		}
	}
	fmt.Fprintln(out, "DNS addresses match expected IPv4 (resolution only, not ownership proof)")
	if len(args) == 4 {
		cert, e := verifyCertificatePair(args[2], args[3], host, nil, time.Now())
		if e != nil {
			return e
		}
		fmt.Fprintf(out, "Certificate/key match, hostname and trust chain valid; expires %s\n", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	} else {
		fmt.Fprintln(out, "Certificate not checked; verify issuance and TLS before cutover")
	}
	return nil
}
