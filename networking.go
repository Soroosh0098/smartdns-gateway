package main

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

var ipv6Global = netip.MustParsePrefix("2000::/3")
var ipv6Reserved = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"),     // special purpose assignments
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("2002::/16"),     // 6to4
	netip.MustParsePrefix("3fff::/20"),     // documentation
}

func publicIPv6(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() || !ipv6Global.Contains(ip) {
		return false
	}
	for _, prefix := range ipv6Reserved {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
func (s *service) clientAddressAllowed(ip netip.Addr) bool {
	if ip.Is4In6() {
		return false
	}
	return (publicIP(ip) && ip != s.ip) || (s.ip6.IsValid() && publicIPv6(ip) && ip != s.ip6)
}
func parseAliases(raw, primary string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 3 {
		return nil, errors.New("at most three additional service hostnames")
	}
	hosts := []string{primary}
	aliases := make([]string, 0, len(parts))
	for _, part := range parts {
		host := canonical(strings.TrimSpace(part))
		if !validHostname(host) || publicSuffix(host) {
			return nil, errors.New("invalid gateway alias")
		}
		for _, known := range hosts {
			if host == known || strings.HasSuffix(host, "."+known) || strings.HasSuffix(known, "."+host) {
				return nil, errors.New("gateway hostnames must not overlap")
			}
		}
		hosts = append(hosts, host)
		aliases = append(aliases, host)
	}
	return aliases, nil
}
func validateAliasPolicy(aliases []string, rules policySet, history []policySnapshot, revision uint64) error {
	for _, host := range aliases {
		if _, e := normalizePolicy(rules, host); e != nil {
			return errors.New("policy conflicts with gateway alias")
		}
		if _, e := normalizeHistory(history, host, revision); e != nil {
			return errors.New("policy history conflicts with gateway alias")
		}
	}
	return nil
}
func (s *service) portalHosts() []string { return append([]string{s.domain}, s.aliases...) }
func (s *service) portalHost(name string) bool {
	name = canonical(name)
	if name == s.domain {
		return true
	}
	for _, alias := range s.aliases {
		if name == alias {
			return true
		}
	}
	return false
}
func (s *service) protectedHost(name string) bool {
	name = canonical(name)
	if name == s.domain || strings.HasSuffix(name, "."+s.domain) {
		return true
	}
	for _, host := range s.aliases {
		if name == host || strings.HasSuffix(name, "."+host) {
			return true
		}
	}
	return false
}
func (s *service) probeHost(name string) (string, bool) {
	suffix := ".probe." + s.domain
	if strings.HasSuffix(name, suffix) {
		return strings.TrimSuffix(name, suffix), true
	}
	for _, host := range s.aliases {
		suffix = ".probe." + host
		if strings.HasSuffix(name, suffix) {
			return strings.TrimSuffix(name, suffix), true
		}
	}
	return "", false
}

// The Caddy loopback proxy preserves Host. In single-host legacy mode retain
// previous behavior. Multi-host mode rejects unconfigured hosts and binds
// client origins to the exact requested portal. Admin remains primary-only.
func (s *service) requestHost(r *http.Request) string {
	if len(s.aliases) == 0 {
		return s.domain
	}
	host := r.Host
	if h, p, e := net.SplitHostPort(host); e == nil {
		if p != "443" {
			return ""
		}
		host = h
	}
	host = canonical(host)
	if s.portalHost(host) {
		return host
	}
	return ""
}
