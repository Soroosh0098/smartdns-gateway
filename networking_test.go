package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestOptInIPv6AndAliasValidation(t *testing.T) {
	for _, raw := range []string{"::1", "fc00::1", "fe80::1", "2001:db8::1", "2002::1", "3fff::1", "::ffff:8.8.8.8"} {
		if publicIPv6(netip.MustParseAddr(raw)) {
			t.Fatalf("accepted reserved address %s", raw)
		}
	}
	if !publicIPv6(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("valid global address rejected")
	}
	for _, raw := range []string{"*.example.net", "dns.example.net", "probe.dns.example.net", "example.net", "x.example.org,x.example.org", "a.example.org,b.example.org,c.example.org,d.example.org"} {
		if _, e := parseAliases(raw, "dns.example.net"); e == nil {
			t.Fatalf("accepted invalid alias list %s", raw)
		}
	}
	cfg := validEnv()
	cfg["PUBLIC_IPV6"] = "2606:4700:4700::1111"
	cfg["PUBLIC_ALIASES"] = "alt.example.net"
	c, e := loadConfig(func(k string) string { return cfg[k] })
	if e != nil || !c.ip6.IsValid() || len(c.aliases) != 1 {
		t.Fatal(e)
	}
	if e = validateAliasPolicy(c.aliases, policySet{Domains: []string{"example.net"}, DirectHosts: []string{}}, nil, 1); e == nil {
		t.Fatal("alias conflict accepted")
	}
	s := makeService(c, []string{"selected.example.org"})
	one := netip.MustParseAddr("2606:4700:4700::1001")
	if !s.clientAddressAllowed(one) || s.clientAddressAllowed(c.ip6) {
		t.Fatal("client IPv6 gateway guard failed")
	}
	q := new(dns.Msg)
	q.SetQuestion("alt.example.net.", dns.TypeAAAA)
	if m := s.bootstrapResponse(q); m == nil || len(m.Answer) != 1 || m.Answer[0].(*dns.AAAA).AAAA.String() != c.ip6.String() {
		t.Fatal("IPv6 bootstrap failed")
	}
	q.SetQuestion("selected.example.org.", dns.TypeAAAA)
	if m := s.resolveFrom(t.Context(), q, one); len(m.Answer) != 1 || m.Answer[0].(*dns.AAAA).AAAA.String() != c.ip6.String() {
		t.Fatal("IPv6 selected answer failed")
	}
	if m := s.resolveFrom(t.Context(), q, netip.MustParseAddr("8.8.8.8")); len(m.Answer) != 0 {
		t.Fatal("IPv4 source unexpectedly got synthetic IPv6 answer")
	}
	q.SetQuestion("selected.example.org.", dns.TypeA)
	if m := s.resolveFrom(t.Context(), q, one); len(m.Answer) != 0 {
		t.Fatal("IPv6 source unexpectedly got synthetic IPv4 answer")
	}
	if s.selected("alt.example.net") || s.selected("x.alt.example.net") {
		t.Fatal("alias relay protection failed")
	}
	token, e := s.newProbe()
	if e != nil {
		t.Fatal(e)
	}
	q.SetQuestion(token+".probe.alt.example.net.", dns.TypeA)
	_ = s.resolveFrom(t.Context(), q, one)
	if !s.probeSeen(token, false) {
		t.Fatal("alias probe was not observed")
	}
	r := httptest.NewRequest("GET", "https://alt.example.net/api/config", nil)
	r.Header.Set("Origin", "https://alt.example.net")
	w := httptest.NewRecorder()
	s.api(w, r)
	var cfgReply map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cfgReply) != nil || cfgReply["hostname"] != "alt.example.net" || cfgReply["primaryHostname"] != c.domain || cfgReply["addressIPv6"] != c.ip6.String() {
		t.Fatalf("alias identity invalid: %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"https://alt.example.net/api/admin/status", "https://unknown.example.net/api/config"} {
		r = httptest.NewRequest("GET", path, nil)
		w = httptest.NewRecorder()
		s.api(w, r)
		if w.Code != 403 {
			t.Fatal("alias admin or unknown host accepted")
		}
	}
	r = httptest.NewRequest("POST", "https://alt.example.net/api/client/status", strings.NewReader("{}"))
	r.Header.Set("Origin", "https://dns.example.net")
	w = httptest.NewRecorder()
	s.api(w, r)
	if w.Code != 403 {
		t.Fatal("cross-host origin accepted")
	}
}

func TestRenderedCaddyMatchesOptInHostnamesWithoutOpeningPorts(t *testing.T) {
	env := validEnv()
	env["PUBLIC_IPV6"] = "2606:4700:4700::1111"
	env["PUBLIC_ALIASES"] = "alt.example.net"
	cfg, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	plan, e := renderCaddy(cfg)
	if e != nil {
		t.Fatal(e)
	}
	for _, expected := range []string{"https://" + cfg.domain, "https://alt.example.net", "https://*.probe.alt.example.net", "[2606:4700:4700::1111]", "bind 127.0.0.1", "fallback_policy reject", "header_up X-Client-IP"} {
		if !strings.Contains(plan, expected) {
			t.Fatalf("missing candidate directive: %s", expected)
		}
	}
	cfg.aliases = []string{"example.net }"}
	if _, e = renderCaddy(cfg); e == nil {
		t.Fatal("unvalidated alias accepted")
	}
}

func TestIPv6RoamingReplacesOldAddressAndPersistsOnlyWhenEnabled(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	codes := addAccessDevice(t, s, admin, "dual", 1)
	v4 := netip.MustParseAddr("8.8.4.4")
	v6 := netip.MustParseAddr("2606:4700:4700::1001")
	if auth, ok := s.activateCredential(v6, codes.Activation, false); !auth || ok {
		t.Fatal("IPv6 enabled without opt-in")
	}
	s.ip6 = netip.MustParseAddr("2606:4700:4700::1111")
	if auth, ok := s.activateCredential(v4, codes.Activation, false); !auth || !ok {
		t.Fatal("IPv4 activation")
	}
	if auth, ok := s.activateCredential(v6, codes.Activation, false); !auth || !ok {
		t.Fatal("IPv6 activation")
	}
	if s.allowed(v4) || !s.allowed(v6) {
		t.Fatal("exact-address roam failed")
	}
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["MANAGED_STATE_PATH"] = path
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	env["MANAGEMENT_WRITE_ENABLED"] = "true"
	env["PUBLIC_IPV6"] = s.ip6.String()
	c, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	resumed := makeService(c, nil)
	if !resumed.allowed(v6) || resumed.allowed(v4) {
		t.Fatal("IPv6 checkpoint did not restore exact grant")
	}
	// Disabling the optional listener must never re-enable its persisted IPv6 grant.
	delete(env, "PUBLIC_IPV6")
	c, e = loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	disabled := makeService(c, nil)
	if disabled.allowed(v6) {
		t.Fatal("disabled IPv6 restored a grant")
	}
}
