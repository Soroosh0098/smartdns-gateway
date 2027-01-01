package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

type config struct {
	management                                                        *management
	dashboard                                                         *dashboardGateway
	dashboardPath, dashboardJobs, dashboardArchives, installationHost string
	certFile, keyFile                                                 string
	adblockCatalog                                                    adblockCatalog
	persistRoaming                                                    bool
	customCertificate                                                 bool
	ip                                                                netip.Addr
	ip6                                                               netip.Addr
	aliases                                                           []string
	domain                                                            string
	activationHash, dohHash                                           [32]byte
	adminHash                                                         [32]byte
	leaseTTL                                                          time.Duration
	domainsPath                                                       string
	directHostsPath                                                   string
	directHosts                                                       map[string]bool
	devicesPath                                                       string
	devices                                                           map[string]deviceCredential
	upstreams                                                         []upstreamConfig
	cacheSize                                                         int
	cacheTTL                                                          time.Duration
}

func validHostname(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	return true
}
func publicSuffix(name string) bool {
	suffix, _ := publicsuffix.PublicSuffix(name)
	return suffix == name
}
func loadConfig(get func(string) string) (config, error) {
	var c config
	var err error
	c.installationHost = canonical(get("PUBLIC_HOSTNAME"))
	c.dashboardPath = get("DASHBOARD_GATEWAY_PATH")
	c.dashboardJobs = get("DASHBOARD_JOBS_PATH")
	c.dashboardArchives = get("DASHBOARD_ARCHIVES_PATH")
	c.certFile = customCertPath
	c.keyFile = customKeyPath
	if c.dashboardPath != "" {
		if get("MANAGED_STATE_PATH") == "" || c.dashboardJobs == "" {
			return c, errors.New("dashboard requires managed state and private jobs")
		}
		v, e := readGateway(c.dashboardPath, c.installationHost)
		if e != nil {
			return c, errors.New("dashboard gateway configuration unreadable")
		}
		c.dashboard = &v
		get = gatewayEnv(v, get)
		if v.CertificateMode == "custom" {
			c.certFile = filepath.Join(filepath.Dir(c.dashboardPath), "certs", v.CertificateID, "fullchain.pem")
			c.keyFile = filepath.Join(filepath.Dir(c.dashboardPath), "certs", v.CertificateID, "key.pem")
		}
	}
	c.ip, err = netip.ParseAddr(get("PUBLIC_IP"))
	if err != nil || !c.ip.Is4() || !publicIP(c.ip) {
		return c, errors.New("PUBLIC_IP must be a public IPv4 address")
	}
	c.domain = canonical(get("PUBLIC_HOSTNAME"))
	if !validHostname(c.domain) || publicSuffix(c.domain) {
		return c, errors.New("PUBLIC_HOSTNAME must be a DNS hostname")
	}
	if v := get("PUBLIC_IPV6"); v != "" {
		c.ip6, err = netip.ParseAddr(v)
		if err != nil || !publicIPv6(c.ip6) {
			return c, errors.New("PUBLIC_IPV6 must be an explicitly enabled global IPv6 address")
		}
	}
	c.aliases, err = parseAliases(get("PUBLIC_ALIASES"), c.domain)
	if err != nil {
		return c, err
	}
	switch get("CERTIFICATE_MODE") {
	case "", "automatic":
	case "custom":
		c.customCertificate = true
		for _, host := range append([]string{c.domain}, c.aliases...) {
			if _, err := verifyCertificatePair(c.certFile, c.keyFile, host, nil, time.Now()); err != nil {
				return c, errors.New("custom certificate preflight failed")
			}
		}
	default:
		return c, errors.New("CERTIFICATE_MODE must be automatic or custom")
	}
	c.devicesPath = get("DEVICES_PATH")
	managedPath := get("MANAGED_STATE_PATH")
	writes := get("MANAGEMENT_WRITE_ENABLED")
	if writes != "" && writes != "true" && writes != "false" {
		return c, errors.New("MANAGEMENT_WRITE_ENABLED must be true or false")
	}
	if writes == "true" && managedPath == "" {
		return c, errors.New("MANAGED_STATE_PATH required")
	}
	if managedPath != "" {
		if c.devicesPath != "" || get("ACTIVATION_SHA256") != "" || get("DOH_SHA256") != "" {
			return c, errors.New("managed mode cannot use other credential modes")
		}
		c.adminHash, err = parseDigest(get("ADMIN_SHA256"))
		if err != nil {
			return c, errors.New("managed mode requires administrator digest")
		}
		p, e := readManaged(managedPath, c.domain, c.adminHash)
		if e != nil {
			return c, errors.New("invalid managed state")
		}
		if e = validateAliasPolicy(c.aliases, p.state.ruleSet(), p.state.PolicyHistory, p.state.Revision); e != nil {
			return c, e
		}
		c.devices = p.devices
		c.directHosts = p.direct
		c.management = &management{path: managedPath, writes: writes == "true", state: p.state}
		c.adblockCatalog, e = optionalAdblock(managedPath+".adblock.txt", p.state.Adblock)
		if e != nil {
			return c, e
		}
		for _, policy := range p.state.Access {
			if policy.StaticIP == c.ip.String() {
				return c, errors.New("static client IP cannot be the gateway address")
			}
		}
		c.persistRoaming = true
	} else if c.devicesPath != "" {
		if get("ACTIVATION_SHA256") != "" || get("DOH_SHA256") != "" {
			return c, errors.New("device mode cannot use legacy shared credentials")
		}
		c.devices, err = readDevices(c.devicesPath)
		if err != nil {
			return c, errors.New("invalid device catalog")
		}
	} else {
		c.activationHash, err = parseDigest(get("ACTIVATION_SHA256"))
		if err != nil {
			return c, errors.New("invalid ACTIVATION_SHA256")
		}
		c.dohHash, err = parseDigest(get("DOH_SHA256"))
		if err != nil {
			return c, errors.New("invalid DOH_SHA256")
		}
		if c.activationHash == c.dohHash {
			return c, errors.New("activation and DoH credentials must differ")
		}
	}
	if v := get("ADMIN_SHA256"); v != "" {
		c.adminHash, err = parseDigest(v)
		if err != nil || c.adminHash == c.activationHash || c.adminHash == c.dohHash || adminConflicts(c.adminHash, c.devices) {
			return c, errors.New("ADMIN_SHA256 must be a distinct credential digest")
		}
	}
	if v := get("PERSIST_ROAMING_LEASES"); v != "" {
		if v != "true" && v != "false" {
			return c, errors.New("PERSIST_ROAMING_LEASES must be true or false")
		}
		if v == "true" && c.management == nil {
			return c, errors.New("persistent roaming requires managed mode")
		}
		c.persistRoaming = v == "true"
	}
	// Turning persistence off must not leave a reusable stale checkpoint.
	// The operator may move it aside while the resolver is stopped.
	if c.management != nil && !c.persistRoaming {
		if _, e := os.Lstat(c.management.path + ".leases.json"); !errors.Is(e, os.ErrNotExist) {
			return c, errors.New("move existing private roaming checkpoint aside before disabling persistence")
		}
	}
	c.leaseTTL = 6 * time.Hour
	if v := get("LEASE_TTL"); v != "" {
		c.leaseTTL, err = time.ParseDuration(v)
		if err != nil || c.leaseTTL < time.Minute || c.leaseTTL > 24*time.Hour {
			return c, errors.New("LEASE_TTL must be between 1m and 24h")
		}
	}
	c.domainsPath = get("DOMAINS_PATH")
	if c.domainsPath == "" {
		c.domainsPath = "/app/domains.txt"
	}
	c.directHostsPath = get("DIRECT_HOSTS_PATH")
	if c.management == nil {
		directRaw, e := readDirectRaw(c.directHostsPath)
		if e != nil {
			return c, errors.New("direct-host catalog unreadable")
		}
		c.directHosts, err = parseDirectHosts(directRaw, c.domain)
		if err != nil {
			return c, err
		}
	}
	c.upstreams, err = parseUpstreams(get("UPSTREAMS"), c.ip)
	if err != nil {
		return c, err
	}
	c.cacheSize = 1024
	c.cacheTTL = 10 * time.Minute
	if v := get("CACHE_SIZE"); v != "" {
		c.cacheSize, err = strconv.Atoi(v)
		if err != nil || c.cacheSize < 0 || c.cacheSize > 4096 {
			return c, errors.New("CACHE_SIZE must be 0..4096")
		}
	}
	if v := get("CACHE_MAX_TTL"); v != "" {
		c.cacheTTL, err = time.ParseDuration(v)
		if err != nil || c.cacheTTL < time.Second || c.cacheTTL > time.Hour {
			return c, errors.New("CACHE_MAX_TTL must be 1s..1h")
		}
	}
	return c, nil
}
