package main

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

func makeService(cfg config, domains []string) *service {
	if cfg.management != nil {
		domains = cfg.management.state.Domains
	}
	s := &service{management: cfg.management, customCertificate: cfg.customCertificate, ip: cfg.ip, ip6: cfg.ip6, aliases: slices.Clone(cfg.aliases), aliasCertCaches: map[string]*certificateCache{}, hash: cfg.activationHash, dohHash: cfg.dohHash, domain: cfg.domain, leaseTTL: cfg.leaseTTL, domains: append([]string(nil), domains...), directHosts: maps.Clone(cfg.directHosts), leases: make(map[netip.Addr]*lease), probes: make(map[string]probe), dnsSlots: make(chan struct{}, 64), proxySlots: make(chan struct{}, 128), devices: maps.Clone(cfg.devices), relayConns: make(map[netip.Addr]map[net.Conn]struct{}), upstreams: cfg.upstreams, cache: newDNSCache(cfg.cacheSize, cfg.cacheTTL), adminHash: cfg.adminHash, started: time.Now()}
	s.dashboard = cfg.dashboard
	s.dashboardPath = cfg.dashboardPath
	s.dashboardJobs = cfg.dashboardJobs
	s.dashboardArchives = cfg.dashboardArchives
	s.installationHost = cfg.installationHost
	s.certFile = cfg.certFile
	s.keyFile = cfg.keyFile
	for _, alias := range s.aliases {
		s.aliasCertCaches[alias] = &certificateCache{}
	}
	keys := slices.Sorted(maps.Keys(cfg.directHosts))
	s.installRuleIndexLocked(policySet{Domains: domains, DirectHosts: keys})
	if cfg.management != nil {
		s.installRuleIndexLocked(cfg.management.state.ruleSet())
		s.adblock.Store(mountAdblock(cfg.adblockCatalog, cfg.management.state.Adblock))
		// Restore static grants from validated managed state first. No
		// journal writes occur here. Then load only matching roaming grants.
		_, policies, _ := normalizeAccess(cfg.management.state.Access, cfg.devices, cfg.management.state.Revision)
		s.replaceAccessLocked(cfg.devices, policies, cfg.management.state.Revision)
		if cfg.persistRoaming {
			s.roamingPath = cfg.management.path + ".leases.json"
			s.restoreRoamingLocked(time.Now())
		}
	}
	return s
}
func parseDomains(raw []byte, domain string) ([]string, error) {
	if len(raw) > 256*1024 {
		return nil, errors.New("domain catalog too large")
	}
	var domains []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		d := canonical(strings.TrimSpace(line))
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		if !validHostname(d) || d == domain || strings.HasSuffix(domain, "."+d) || strings.HasSuffix(d, "."+domain) || publicSuffix(d) {
			return nil, errors.New("invalid selected domain")
		}
		if !seen[d] {
			domains = append(domains, d)
			seen[d] = true
		}
	}
	if len(domains) > 2048 {
		return nil, errors.New("invalid domain catalog size")
	}
	return domains, nil
}
func (s *service) reload(raw []byte) error {
	domains, e := parseDomains(raw, s.domain)
	if e != nil {
		return e
	}
	s.domainMu.Lock()
	if e = validateAliasPolicy(s.aliases, policySet{Domains: domains, DirectHosts: slices.Sorted(maps.Keys(s.directHosts))}, nil, 1); e != nil {
		s.domainMu.Unlock()
		return e
	}
	s.installRuleIndexLocked(policySet{Domains: domains, DirectHosts: slices.Sorted(maps.Keys(s.directHosts))})
	s.domainMu.Unlock()
	appLog.Printf("domain catalog updated: %d suffixes (leases preserved)", len(domains))
	return nil
}

// Relay policy reload is all-or-nothing for both catalogs. Existing leases remain intact.
func (s *service) reloadPolicy(raw, directRaw []byte) error {
	domains, e := parseDomains(raw, s.domain)
	if e != nil {
		return e
	}
	direct, e := parseDirectHosts(directRaw, s.domain)
	if e != nil {
		return e
	}
	if e = validateAliasPolicy(s.aliases, policySet{Domains: domains, DirectHosts: slices.Sorted(maps.Keys(direct))}, nil, 1); e != nil {
		return e
	}
	s.domainMu.Lock()
	s.installRuleIndexLocked(policySet{Domains: domains, DirectHosts: slices.Sorted(maps.Keys(direct))})
	s.domainMu.Unlock()
	appLog.Printf("domain policy updated: %d suffixes, %d exact direct hosts (leases preserved)", len(domains), len(direct))
	return nil
}
