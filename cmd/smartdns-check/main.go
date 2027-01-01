// smartdns-check tests a private gateway from the network where it is invoked.
// It never consults or changes the host's DNS configuration.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type settings struct {
	host, ip                             string
	udpPort, tcpPort, dotPort, httpsPort string
	timeout                              time.Duration
	tlsConfig                            *tls.Config
}
type checkResult struct {
	Transport string `json:"transport"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
}
type report struct {
	Gateway string        `json:"gateway"`
	Address string        `json:"address"`
	Active  *bool         `json:"networkActive,omitempty"`
	HTTPS   bool          `json:"httpsVerified"`
	Checks  []checkResult `json:"checks"`
}
type checker struct {
	cfg    settings
	client *http.Client
}

func validHost(h string) bool {
	if len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	_, err := netip.ParseAddr(h)
	return err != nil
}
func hexCode(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil && s == strings.ToLower(s)
}
func defaultTLS(host string) *tls.Config {
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}
func newChecker(cfg settings) *checker {
	tl := cfg.tlsConfig
	if tl == nil {
		tl = defaultTLS(cfg.host)
	} else {
		tl = tl.Clone()
		tl.ServerName = cfg.host
		tl.MinVersion = tls.VersionTLS12
	}
	dial := &net.Dialer{Timeout: cfg.timeout}
	tr := &http.Transport{TLSClientConfig: tl, DisableKeepAlives: true, DisableCompression: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(addr)
		if e != nil || !strings.EqualFold(h, cfg.host) || p != cfg.httpsPort {
			return nil, errors.New("unexpected connection destination")
		}
		return dial.DialContext(ctx, "tcp", net.JoinHostPort(cfg.ip, p))
	}}
	// Do not honor environment proxies or redirect a credential-bearing URL.
	return &checker{cfg: cfg, client: &http.Client{Transport: tr, Timeout: cfg.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (c *checker) request(method, path, contentType string, body []byte) (int, []byte, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.timeout)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, "https://"+net.JoinHostPort(c.cfg.host, c.cfg.httpsPort)+path, bytes.NewReader(body))
	if e != nil {
		return 0, nil, "", errors.New("invalid request")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	r, e := c.client.Do(req)
	// Never return a url.Error: it may include the DoH credential in its URL.
	if e != nil {
		return 0, nil, "", errors.New("HTTPS connection or TLS validation failed")
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 8193))
	if e != nil || len(b) > 8192 {
		return r.StatusCode, nil, "", errors.New("response unreadable or oversized")
	}
	return r.StatusCode, b, r.Header.Get("Content-Type"), nil
}
func (c *checker) jsonRequest(method, path string, out any) error {
	status, b, _, e := c.request(method, path, "", nil)
	if e != nil {
		return e
	}
	if status != 200 {
		return fmt.Errorf("HTTPS status %d", status)
	}
	if e = json.Unmarshal(b, out); e != nil {
		return errors.New("invalid gateway JSON response")
	}
	return nil
}
func (c *checker) verifyGateway() (*bool, error) {
	var cfg struct {
		Hostname    string `json:"hostname"`
		Address     string `json:"address"`
		AddressIPv6 string `json:"addressIPv6"`
	}
	if e := c.jsonRequest("GET", "/api/config", &cfg); e != nil {
		return nil, e
	}
	target := cfg.Address
	if ip, e := netip.ParseAddr(c.cfg.ip); e == nil && ip.Is6() {
		target = cfg.AddressIPv6
	}
	if cfg.Hostname != c.cfg.host || target != c.cfg.ip {
		return nil, errors.New("gateway identity does not match the requested hostname/IP")
	}
	var access struct {
		Active *bool `json:"active"`
	}
	if e := c.jsonRequest("GET", "/api/access", &access); e != nil {
		return nil, nil
	}
	return access.Active, nil
}
func (c *checker) newProbe() (string, error) {
	var p struct {
		Token string `json:"token"`
	}
	if e := c.jsonRequest("POST", "/api/probe", &p); e != nil {
		return "", e
	}
	if !hexCode(p.Token, 32) {
		return "", errors.New("invalid probe token")
	}
	seen, e := c.probeSeen(p.Token)
	if e != nil {
		return "", e
	}
	if seen {
		return "", errors.New("probe was already marked before the DNS query")
	}
	return p.Token, nil
}
func (c *checker) probeSeen(token string) (bool, error) {
	var p struct {
		Connected *bool `json:"connected"`
	}
	if e := c.jsonRequest("GET", "/api/probe?token="+token, &p); e != nil {
		return false, e
	}
	if p.Connected == nil {
		return false, errors.New("invalid probe status")
	}
	return *p.Connected, nil
}
func (c *checker) exchange(transport string, q *dns.Msg, doh string) (*dns.Msg, error) {
	if transport == "doh" {
		wire, e := q.Pack()
		if e != nil {
			return nil, errors.New("could not encode DNS query")
		}
		status, b, ctype, e := c.request("POST", "/dns-query/"+doh, "application/dns-message", wire)
		if e != nil {
			return nil, e
		}
		if status != 200 {
			return nil, fmt.Errorf("DoH HTTP status %d", status)
		}
		media, _, e := mime.ParseMediaType(ctype)
		if e != nil || media != "application/dns-message" {
			return nil, errors.New("unexpected DoH response type")
		}
		m := new(dns.Msg)
		if e = m.Unpack(b); e != nil {
			return nil, errors.New("invalid DoH response")
		}
		return m, nil
	}
	client := &dns.Client{Net: transport, Timeout: c.cfg.timeout}
	port := c.cfg.tcpPort
	switch transport {
	case "udp":
		port = c.cfg.udpPort
	case "dot":
		client.Net = "tcp-tls"
		port = c.cfg.dotPort
		if c.cfg.tlsConfig == nil {
			client.TLSConfig = defaultTLS(c.cfg.host)
		} else {
			client.TLSConfig = c.cfg.tlsConfig.Clone()
			client.TLSConfig.ServerName = c.cfg.host
			client.TLSConfig.MinVersion = tls.VersionTLS12
		}
	}
	m, _, e := client.Exchange(q, net.JoinHostPort(c.cfg.ip, port))
	if e != nil {
		if ne, ok := e.(net.Error); ok && ne.Timeout() {
			return nil, errors.New("DNS request timed out")
		}
		return nil, errors.New("DNS connection or TLS validation failed")
	}
	return m, nil
}
func (c *checker) check(transport, code string, active *bool) checkResult {
	fail := func(detail string) checkResult { return checkResult{transport, "failed", detail} }
	token, e := c.newProbe()
	if e != nil {
		return fail(e.Error())
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(token+".probe."+c.cfg.host), dns.TypeA)
	m, e := c.exchange(transport, q, code)
	if e != nil {
		if active != nil && !*active && transport != "doh" {
			return checkResult{transport, "inactive", "network not activated; " + e.Error()}
		}
		return fail(e.Error())
	}
	if m == nil || !m.Response || m.Opcode != dns.OpcodeQuery || m.Id != q.Id || m.Truncated || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		return fail("DNS response does not match the probe query")
	}
	if m.Rcode == dns.RcodeRefused && active != nil && !*active && transport != "doh" {
		return checkResult{transport, "inactive", "network not activated; DNS refused"}
	}
	if m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
		return fail("expected intentional NXDOMAIN probe response")
	}
	seen, e := c.probeSeen(token)
	if e != nil {
		return fail(e.Error())
	}
	if !seen {
		return fail("DNS response received, but the gateway did not observe the probe")
	}
	return checkResult{transport, "pass", "matching DNS answer and genuine gateway probe verified"}
}
func run(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("smartdns-check", flag.ContinueOnError)
	fs.SetOutput(errOut)
	host := fs.String("host", "", "gateway's public TLS hostname")
	ip := fs.String("ip", "", "gateway's explicit IPv4 or IPv6 address")
	transports := fs.String("transports", "udp,tcp,dot", "comma-separated udp,tcp,dot,doh")
	timeout := fs.Duration("timeout", 5*time.Second, "per request timeout (1s–20s)")
	readDoH := fs.Bool("doh-code-stdin", false, "read separate DoH code from stdin (may renew/roam its lease)")
	jsonOut := fs.Bool("json", false, "emit JSON diagnostics")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	*host = strings.ToLower(strings.TrimSuffix(*host, "."))
	addr, e := netip.ParseAddr(*ip)
	if fs.NArg() != 0 || !validHost(*host) || e != nil || addr.Is4In6() || addr.Zone() != "" || *timeout < time.Second || *timeout > 20*time.Second {
		fmt.Fprintln(errOut, "Require -host DNS hostname, -ip IPv4 or IPv6 address and timeout 1s–20s.")
		return 2
	}
	modes := strings.Split(*transports, ",")
	seen := map[string]bool{}
	for _, mode := range modes {
		if seen[mode] || mode != "udp" && mode != "tcp" && mode != "dot" && mode != "doh" {
			fmt.Fprintln(errOut, "Invalid or duplicate transport.")
			return 2
		}
		seen[mode] = true
	}
	if seen["doh"] != *readDoH {
		fmt.Fprintln(errOut, "DoH requires explicit -doh-code-stdin; do not put credentials in command arguments.")
		return 2
	}
	code := ""
	if *readDoH {
		raw, e := io.ReadAll(io.LimitReader(in, 129))
		if e != nil || len(raw) > 128 || !hexCode(strings.TrimSpace(string(raw)), 64) {
			fmt.Fprintln(errOut, "Invalid private DoH code input.")
			return 2
		}
		code = strings.TrimSpace(string(raw))
	}
	c := newChecker(settings{host: *host, ip: addr.String(), udpPort: "53", tcpPort: "53", dotPort: "853", httpsPort: "443", timeout: *timeout})
	r := report{Gateway: *host, Address: addr.String(), Checks: []checkResult{}}
	active, e := c.verifyGateway()
	r.Active = active
	r.HTTPS = e == nil
	ok := e == nil
	if e != nil {
		r.Checks = append(r.Checks, checkResult{"https", "failed", e.Error()})
	} else {
		for _, mode := range modes {
			check := c.check(mode, code, active)
			r.Checks = append(r.Checks, check)
			ok = ok && check.Status == "pass"
		}
	}
	if *jsonOut {
		if e = json.NewEncoder(out).Encode(r); e != nil {
			return 1
		}
	} else {
		fmt.Fprintf(out, "Gateway: %s (%s)\nHTTPS identity verified: %t\n", r.Gateway, r.Address, r.HTTPS)
		if r.Active != nil {
			fmt.Fprintf(out, "Initial network activation: %t\n", *r.Active)
		}
		for _, x := range r.Checks {
			fmt.Fprintf(out, "%-5s %-8s %s\n", x.Transport, x.Status, x.Detail)
		}
	}
	if !ok {
		return 1
	}
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
