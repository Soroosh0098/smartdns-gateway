package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

type gatewayTransaction struct {
	ID        string           `json:"id"`
	Previous  dashboardGateway `json:"previous"`
	Caddyfile string           `json:"caddyfile"`
}
type gatewayController struct {
	path, dir, queue, state, anchor string
	admin                           [32]byte
	get                             func(string) string
}

func (g gatewayController) configPath() string { return filepath.Join(g.dir, "Caddyfile") }
func (g gatewayController) txnPath() string    { return filepath.Join(g.dir, "transaction.json") }
func caddyApply(text string) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", "/dashboard-socket/caddy.sock")
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	req, e := http.NewRequest("POST", "http://localhost/load", strings.NewReader(text))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	r, e := client.Do(req)
	if e != nil {
		return errors.New("Caddy administration socket unavailable")
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 8192))
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return errors.New("Caddy rejected generated configuration")
	}
	return nil
}
func gatewayDNSMatches(ctx context.Context, host string, v dashboardGateway) error {
	addresses, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if e != nil || len(addresses) == 0 {
		return errors.New("hostname DNS lookup failed")
	}
	v4, v6 := false, false
	for _, a := range addresses {
		if a.Unmap().String() == v.Address {
			v4 = true
		} else if v.AddressIPv6 != "" && a.String() == v.AddressIPv6 {
			v6 = true
		} else {
			return errors.New("hostname DNS has an unexpected address")
		}
	}
	if !v4 || (v.AddressIPv6 != "" && !v6) {
		return errors.New("hostname DNS does not match configured addresses")
	}
	return nil
}
func checkDashboardUpstreams(v dashboardGateway) error {
	ip, _ := netip.ParseAddr(v.Address)
	up, e := parseUpstreams(v.Upstreams, ip)
	if e != nil {
		return e
	}
	healthy := 0
	for _, u := range up {
		a, _ := netip.ParseAddrPort(u.address)
		if localInterfaceIP(a.Addr()) {
			return errors.New("upstream cannot be a local interface")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		q := new(dns.Msg)
		q.SetQuestion("example.org.", dns.TypeA)
		client := &dns.Client{Net: u.network, Timeout: 3 * time.Second}
		if u.network == "tcp-tls" {
			client.TLSConfig = &tls.Config{ServerName: u.serverName, MinVersion: tls.VersionTLS12}
		}
		m, _, err := client.ExchangeContext(ctx, q, u.address)
		cancel()
		if err == nil && matchesUpstream(q, m) && m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
			healthy++
		}
	}
	if healthy == 0 {
		return errors.New("no configured upstream passed DNS verification")
	}
	return nil
}
func gatewayCertReady(v dashboardGateway, gdir string) bool {
	for _, host := range append([]string{v.Hostname}, v.Aliases...) {
		if v.CertificateMode == "custom" {
			p := filepath.Join(gdir, "certs", v.CertificateID)
			if _, e := verifyCertificatePair(filepath.Join(p, "fullchain.pem"), filepath.Join(p, "key.pem"), host, nil, time.Now()); e != nil {
				return false
			}
		} else {
			paths, _ := filepath.Glob("/certs/caddy/certificates/*/" + host + "/" + host + ".crt")
			ok := false
			for _, p := range paths {
				if _, e := verifyCertificatePair(p, strings.TrimSuffix(p, ".crt")+".key", host, nil, time.Now()); e == nil {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
	}
	return true
}
func gatewayTransportHealth(v dashboardGateway) bool {
	for _, ip := range []string{v.Address, v.AddressIPv6} {
		if ip == "" {
			continue
		}
		qt := uint16(dns.TypeA)
		if strings.Contains(ip, ":") {
			qt = dns.TypeAAAA
		}
		for _, network := range []string{"udp", "tcp", "tcp-tls"} {
			port := "53"
			cl := &dns.Client{Net: network, Timeout: 2 * time.Second}
			if network == "tcp-tls" {
				port = "853"
				cl.TLSConfig = &tls.Config{ServerName: v.Hostname, MinVersion: tls.VersionTLS12}
			}
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(v.Hostname), qt)
			r, _, e := cl.Exchange(q, net.JoinHostPort(ip, port))
			if e != nil || !matchesUpstream(q, r) || r.Rcode != dns.RcodeSuccess {
				return false
			}
			found := false
			for _, a := range r.Answer {
				switch rr := a.(type) {
				case *dns.A:
					found = found || rr.A.String() == ip
				case *dns.AAAA:
					found = found || rr.AAAA.String() == ip
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}
func (g gatewayController) waitResolver(v dashboardGateway, timeout time.Duration) bool {
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		dashboardHeartbeat(g.queue)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:8081/api/config", nil)
		req.Host = v.Hostname
		req.Header.Set("X-Client-IP", "127.0.0.1")
		client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
		response, e := client.Do(req)
		var observed struct {
			Hostname    string `json:"hostname"`
			Address     string `json:"address"`
			AddressIPv6 string `json:"addressIPv6"`
			Generation  uint64 `json:"gatewayGeneration"`
		}
		if e == nil {
			_ = json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&observed)
			_ = response.Body.Close()
		}
		cancel()
		client.CloseIdleConnections()
		if e == nil && observed.Hostname == v.Hostname && observed.Address == v.Address && observed.AddressIPv6 == v.AddressIPv6 && observed.Generation == v.Generation {
			// Verify the live public HTTPS path using explicit IP and trusted SNI.
			t := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(v.Address, "443"))
			}, TLSClientConfig: &tls.Config{ServerName: v.Hostname, MinVersion: tls.VersionTLS12}}
			h := &http.Client{Transport: t, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
			r, e := h.Get("https://" + v.Hostname + "/api/config")
			if e == nil {
				_ = r.Body.Close()
				t.CloseIdleConnections()
				if r.StatusCode == 200 && gatewayTransportHealth(v) {
					return true
				}
			}
			t.CloseIdleConnections()
		}
		time.Sleep(time.Second)
	}
	return false
}
func (g gatewayController) rollback(tx gatewayTransaction) bool {
	old := tx.Previous
	cur, e := readGateway(g.path, g.anchor)
	if e == nil && cur.Generation != old.Generation {
		old.Generation = cur.Generation + 1
	}
	// Restore persisted files regardless of reload result, and do not destroy any
	// staged certificate. A valid previous configuration remains recoverable.
	if e := atomicPrivate(g.configPath(), []byte(tx.Caddyfile)); e != nil {
		return false
	}
	loaded := caddyApply(tx.Caddyfile) == nil
	if e := privateJSON(g.path, old, false); e != nil {
		return false
	}
	if !loaded {
		return false
	}
	return g.waitResolver(old, 30*time.Second)
}
func sameEdge(a, b dashboardGateway) bool {
	return a.Hostname == b.Hostname && a.Address == b.Address && a.AddressIPv6 == b.AddressIPv6 && slices.Equal(a.Aliases, b.Aliases) && a.CertificateMode == b.CertificateMode && a.CertificateID == b.CertificateID
}
func (g gatewayController) apply(job dashboardJob) (result dashboardResult) {
	fail := func(msg string) dashboardResult { return dashboardResult{Message: msg} }
	cur, e := readGateway(g.path, g.anchor)
	if e != nil {
		return fail("Current gateway configuration unavailable.")
	}
	p, e := readManaged(g.state, g.anchor, g.admin)
	if e != nil || p.state.Revision != job.Revision {
		return fail("Managed revision changed; refresh and retry.")
	}
	if job.Action != "apply-gateway" && job.Action != "restart" {
		return fail("Unsupported gateway operation.")
	}
	candidate := cur
	if job.Action == "apply-gateway" {
		if job.Gateway == nil || job.Gateway.Generation != cur.Generation {
			return fail("Gateway generation changed; refresh and retry.")
		}
		candidate = *job.Gateway
		// The installation anchor and previous primary remain reachable to preserve
		// old client URLs, recovery AAD and the existing network during issuance.
		candidate.Hostname = canonical(strings.TrimSpace(candidate.Hostname))
		for _, host := range []string{g.anchor, cur.Hostname} {
			if host != candidate.Hostname && !containsHost(candidate.Aliases, host) {
				candidate.Aliases = append(candidate.Aliases, host)
			}
		}
		if candidate.CertificateMode == "custom" {
			if job.Certificate != "" || job.PrivateKey != "" {
				if len(job.Certificate) > 128*1024 || len(job.PrivateKey) > 64*1024 || job.Certificate == "" || job.PrivateKey == "" {
					return fail("Provide a complete certificate and matching private key.")
				}
				candidate.CertificateID = job.ID
			} else if cur.CertificateMode == "custom" {
				candidate.CertificateID = cur.CertificateID
			} else {
				return fail("A custom certificate and private key are required.")
			}
		} else {
			candidate.CertificateID = ""
			if job.Certificate != "" || job.PrivateKey != "" {
				return fail("Certificate upload requires custom mode.")
			}
		}
	}
	candidate.Generation = cur.Generation + 1
	candidate, e = normalizeDashboardGateway(candidate, g.anchor)
	if e != nil {
		return fail("Hostname, address, certificate mode or resolver settings are invalid. Keep the installation hostname and previous primary as non-overlapping aliases.")
	}
	// Bound IP changes to actual addresses on this server; never configure an
	// arbitrary external bind or modify host/provider networking.
	ip, _ := netip.ParseAddr(candidate.Address)
	if !localInterfaceIP(ip) {
		return fail("The IPv4 address is not assigned to this server.")
	}
	if candidate.AddressIPv6 != "" {
		ip6, _ := netip.ParseAddr(candidate.AddressIPv6)
		if !localInterfaceIP(ip6) {
			return fail("The IPv6 address is not assigned to this server.")
		}
	}
	if _, e = prepareManaged(p.state, candidate.Hostname, g.admin); e != nil || validateAliasPolicy(candidate.Aliases, p.state.ruleSet(), p.state.PolicyHistory, p.state.Revision) != nil {
		return fail("New gateway hostnames conflict with current routing or history.")
	}
	for _, access := range p.state.Access {
		if access.StaticIP == candidate.Address {
			return fail("The proposed gateway IP conflicts with a static client.")
		}
	}
	edgeChanged := !sameEdge(cur, candidate)
	if edgeChanged {
		for _, host := range append([]string{candidate.Hostname}, candidate.Aliases...) {
			dashboardHeartbeat(g.queue)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			e = gatewayDNSMatches(ctx, host, candidate)
			cancel()
			if e != nil {
				return fail("Public DNS must resolve every active hostname exclusively to the configured addresses before applying.")
			}
		}
	}
	if cur.Upstreams != candidate.Upstreams {
		if e = checkDashboardUpstreams(candidate); e != nil {
			return fail("New upstream DNS servers failed verification. Existing settings retained.")
		}
	}
	keepCert := false
	if candidate.CertificateMode == "custom" && candidate.CertificateID == job.ID {
		defer func() {
			if !keepCert {
				d := filepath.Join(g.dir, "certs", job.ID)
				_ = os.Remove(filepath.Join(d, "fullchain.pem"))
				_ = os.Remove(filepath.Join(d, "key.pem"))
				_ = os.Remove(d)
			}
		}()
		dir := filepath.Join(g.dir, "certs", job.ID)
		if e = os.Mkdir(dir, 0700); e != nil {
			return fail("Certificate staging failed.")
		}
		if e = writeRecoveryFile(filepath.Join(dir, "fullchain.pem"), []byte(job.Certificate)); e != nil {
			return fail("Certificate staging failed.")
		}
		if e = writeRecoveryFile(filepath.Join(dir, "key.pem"), []byte(job.PrivateKey)); e != nil {
			return fail("Certificate key staging failed.")
		}
		if !gatewayCertReady(candidate, g.dir) {
			return fail("Certificate/key mismatch, untrusted chain, expiry, or hostname mismatch. Existing certificate retained.")
		}
	}
	if candidate.CertificateMode == "custom" && !gatewayCertReady(candidate, g.dir) {
		return fail("Custom certificate does not cover every active hostname or is untrusted.")
	}
	oldCaddy, e := readRegularBounded(g.configPath(), 128*1024, true)
	if e != nil {
		return fail("Previous Caddy configuration unavailable.")
	}
	plan, e := dashboardCaddy(candidate)
	if e != nil {
		return fail("Generated gateway configuration is invalid.")
	}
	tx := gatewayTransaction{ID: job.ID, Previous: cur, Caddyfile: string(oldCaddy)}
	if e = privateJSON(g.txnPath(), tx, true); e != nil {
		return fail("A gateway transaction already exists.")
	}
	committed := false
	defer func() {
		if !committed {
			if !g.rollback(tx) {
				result = dashboardResult{Message: "Apply failed and rollback health is not yet verified. Previous files restored where possible; contact the operator."}
				// Keep transaction and candidate certificate until recovery succeeds.
				keepCert = true
				return
			}
		}
		_ = os.Remove(g.txnPath())
	}()
	if edgeChanged {
		if e = caddyApply(plan); e != nil {
			return fail("Caddy rejected the candidate; previous settings are being restored.")
		}
		deadline := time.Now().Add(110 * time.Second)
		for !gatewayCertReady(candidate, g.dir) {
			dashboardHeartbeat(g.queue)
			if time.Now().After(deadline) {
				return fail("Certificate issuance or verification timed out; previous configuration restored.")
			}
			time.Sleep(2 * time.Second)
		}
		if e = atomicPrivate(g.configPath(), []byte(plan)); e != nil {
			return fail("Could not persist Caddy configuration.")
		}
	}
	latest, e := readManaged(g.state, g.anchor, g.admin)
	if e != nil || latest.state.Revision != job.Revision || !reflect.DeepEqual(latest.state, p.state) {
		return fail("Managed state changed before apply; previous configuration retained.")
	}
	if e = privateJSON(g.path, candidate, false); e != nil {
		return fail("Could not commit gateway configuration.")
	}
	if !g.waitResolver(candidate, 35*time.Second) {
		return fail("New resolver or HTTPS health check failed; prior configuration restored.")
	}
	committed = true
	keepCert = true
	return dashboardResult{OK: true, Message: "Gateway settings applied; HTTPS, UDP, TCP and DoT verified.", Info: map[string]any{"generation": candidate.Generation, "hostname": candidate.Hostname, "address": candidate.Address}}
}
func runGatewayWorker(get func(string) string) error {
	path, jobs, state := get("DASHBOARD_GATEWAY_PATH"), get("DASHBOARD_JOBS_PATH"), get("MANAGED_STATE_PATH")
	anchor := canonical(get("PUBLIC_HOSTNAME"))
	admin, e := parseDigest(get("ADMIN_SHA256"))
	if path == "" || jobs == "" || state == "" || e != nil || !validHostname(anchor) {
		return errors.New("gateway controller configuration invalid")
	}
	g := gatewayController{path: path, dir: filepath.Dir(path), queue: filepath.Join(jobs, "gateway"), state: state, anchor: anchor, admin: admin, get: get}
	// Interrupted apply is always rolled back unless it was fully committed.
	var tx gatewayTransaction
	if readDashboardJSON(g.txnPath(), &tx, dashboardMaxJob) == nil {
		var last dashboardResult
		if readDashboardJSON(filepath.Join(g.queue, "result.json"), &last, dashboardMaxJob) != nil || last.ID != tx.ID || !last.OK {
			if !g.rollback(tx) {
				return errors.New("gateway rollback health unverified")
			}
		}
		_ = os.Remove(g.txnPath())
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		dashboardHeartbeat(g.queue)
		if _, err := os.Lstat(g.txnPath()); err == nil {
			return errors.New("unfinished gateway transaction; restarting recovery")
		}
		processDashboardJob(g.queue, g.apply)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
