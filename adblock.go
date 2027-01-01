package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

const maxAdblockBytes = 8 * 1024 * 1024
const maxAdblockEntries = 250000
const maxAdblockExceptions = 256

// The list is data only: one literal ASCII DNS domain per line. Comments
// are ignored; wildcards, URLs, regexes, IPs, and malformed names are refused.
type adblockCatalog struct {
	domains  map[string]bool
	checksum string
	skipped  int
}
type adblockSettings struct {
	Enabled    bool     `json:"enabled"`
	Exceptions []string `json:"exceptions"`
}
type adblockRuntime struct {
	catalog    adblockCatalog
	settings   adblockSettings
	exceptions map[string]bool
}
type adblockSummary struct {
	Available  bool     `json:"available"`
	Enabled    bool     `json:"enabled"`
	Entries    int      `json:"entries"`
	Skipped    int      `json:"skipped"`
	SHA256     string   `json:"sha256,omitempty"`
	Exceptions []string `json:"exceptions"`
	Blocked    uint64   `json:"blocked"`
}

func parseAdblock(raw []byte) (adblockCatalog, error) {
	var c adblockCatalog
	if len(raw) == 0 || len(raw) > maxAdblockBytes {
		return c, errors.New("adblock list missing or oversized")
	}
	c.domains = make(map[string]bool)
	scan := bufio.NewScanner(bytes.NewReader(raw))
	scan.Buffer(make([]byte, 1024), 4096)
	count := 0
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count++
		if count > maxAdblockEntries {
			return adblockCatalog{}, errors.New("adblock list has too many entries")
		}
		name := canonical(line)
		if !validHostname(name) {
			return adblockCatalog{}, fmt.Errorf("invalid adblock domain at entry %d", count)
		}
		// Never apply broad public-suffix rules, even if a third-party feed lists one.
		if publicSuffix(name) {
			c.skipped++
			continue
		}
		c.domains[name] = true
	}
	if scan.Err() != nil || len(c.domains) == 0 {
		return adblockCatalog{}, errors.New("adblock list invalid or empty")
	}
	sum := sha256.Sum256(raw)
	c.checksum = hex.EncodeToString(sum[:])
	return c, nil
}
func readAdblock(path string) (adblockCatalog, error) {
	raw, e := readRegularBounded(path, maxAdblockBytes, true)
	if e != nil {
		return adblockCatalog{}, e
	}
	return parseAdblock(raw)
}
func normalizeAdblock(p *adblockSettings) (*adblockSettings, error) {
	if p == nil {
		return nil, nil
	}
	if len(p.Exceptions) > maxAdblockExceptions {
		return nil, errors.New("too many adblock exceptions")
	}
	out := adblockSettings{Enabled: p.Enabled, Exceptions: []string{}}
	for _, v := range p.Exceptions {
		n := canonical(strings.TrimSpace(v))
		if !validHostname(n) || publicSuffix(n) {
			return nil, errors.New("invalid adblock exception")
		}
		out.Exceptions = append(out.Exceptions, n)
	}
	slices.Sort(out.Exceptions)
	out.Exceptions = slices.Compact(out.Exceptions)
	return &out, nil
}
func mountAdblock(c adblockCatalog, settings *adblockSettings) *adblockRuntime {
	p := adblockSettings{Exceptions: []string{}}
	if settings != nil {
		p = *settings
	}
	return &adblockRuntime{catalog: c, settings: p, exceptions: ruleMap(p.Exceptions)}
}
func (a *adblockRuntime) active() bool {
	return a != nil && a.settings.Enabled && len(a.catalog.domains) > 0
}
func (a *adblockRuntime) blocked(name string) bool {
	return a.active() && suffixMatch(name, a.exceptions) == "" && suffixMatch(name, a.catalog.domains) != ""
}
func (s *service) adblockStatus() adblockSummary {
	a := s.adblock.Load()
	v := adblockSummary{Exceptions: []string{}, Blocked: s.adblockBlocked.Load()}
	if a != nil {
		v.Available = len(a.catalog.domains) > 0
		v.Enabled = a.active()
		v.Entries = len(a.catalog.domains)
		v.Skipped = a.catalog.skipped
		v.SHA256 = a.catalog.checksum
		v.Exceptions = append([]string{}, a.settings.Exceptions...)
	}
	return v
}
func (s *service) adblockFor(qname string, d policyDecision) *adblockRuntime {
	a := s.adblock.Load()
	if !a.active() || d.RuleType != "default" || s.protectedHost(qname) || suffixMatch(qname, a.exceptions) != "" {
		return nil
	}
	return a
}
func (s *service) adblockAlias(a *adblockRuntime, m *dns.Msg) bool {
	if a == nil || m == nil || m.Rcode != dns.RcodeSuccess {
		return false
	}
	for _, rr := range m.Answer {
		var target string
		switch v := rr.(type) {
		case *dns.CNAME:
			target = v.Target
		case *dns.DNAME:
			target = v.Target
		case *dns.SVCB:
			target = v.Target
		case *dns.HTTPS:
			target = v.Target
		}
		target = canonical(target)
		if target != "" && s.decide(target).RuleType == "default" && a.blocked(target) {
			return true
		}
	}
	return false
}

// Validation is operator-only and never fetches a network resource.
func validateAdblockCommand(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: adblock-validate PRIVATE_LIST")
	}
	c, e := readAdblock(args[0])
	if e != nil {
		return e
	}
	_, e = fmt.Fprintf(out, "Adblock entries=%d skipped_public_suffixes=%d sha256=%s\n", len(c.domains), c.skipped, c.checksum)
	return e
}
func optionalAdblock(path string, setting *adblockSettings) (adblockCatalog, error) {
	_, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) && (setting == nil || !setting.Enabled) {
		return adblockCatalog{}, nil
	}
	if e != nil {
		return adblockCatalog{}, errors.New("adblock list unavailable")
	}
	c, e := readAdblock(path)
	if e != nil {
		if setting == nil || !setting.Enabled {
			appLog.Print("optional adblock file rejected; filtering disabled")
			return adblockCatalog{}, nil
		}
		return adblockCatalog{}, errors.New("adblock list invalid")
	}
	return c, nil
}

// Managed SIGHUP reloads only the optional adblock data, never the trusted
// routing/access state. Serialize with preference edits; failed refresh leaves
// the previous immutable snapshot in use.
func (s *service) reloadAdblock() error {
	m := s.management
	if m == nil {
		return errors.New("managed mode required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, e := readAdblock(m.path + ".adblock.txt")
	if e != nil {
		return e
	}
	s.adblock.Store(mountAdblock(c, m.state.Adblock))
	return nil
}
func (s *service) adblockPreview(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	if r.Method != "POST" || s.management == nil {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
	}
	if r.Header.Get("Content-Type") != "application/json" || decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	name := canonical(strings.TrimSpace(req.Hostname))
	if !validHostname(name) {
		http.Error(w, "invalid hostname", 400)
		return
	}
	a := s.adblock.Load()
	listed, excepted, enabled := false, false, false
	if a != nil {
		listed = suffixMatch(name, a.catalog.domains) != ""
		excepted = suffixMatch(name, a.exceptions) != ""
		enabled = a.active()
	}
	d := s.decide(name)
	jsonReply(w, 200, map[string]any{"hostname": name, "listed": listed, "excepted": excepted, "enabled": enabled, "policyOverride": d.RuleType != "default", "wouldBlock": enabled && listed && !excepted && d.RuleType == "default"})
}
