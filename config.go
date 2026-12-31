package main

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

type config struct {
	ip                      netip.Addr
	domain                  string
	activationHash, dohHash [32]byte
	leaseTTL                time.Duration
	domainsPath             string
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
	c.ip, err = netip.ParseAddr(get("PUBLIC_IP"))
	if err != nil || !c.ip.Is4() || !publicIP(c.ip) {
		return c, errors.New("PUBLIC_IP must be a public IPv4 address")
	}
	c.domain = canonical(get("PUBLIC_HOSTNAME"))
	if !validHostname(c.domain) || publicSuffix(c.domain) {
		return c, errors.New("PUBLIC_HOSTNAME must be a DNS hostname")
	}
	for _, pair := range []struct {
		name string
		dst  *[32]byte
	}{{"ACTIVATION_SHA256", &c.activationHash}, {"DOH_SHA256", &c.dohHash}} {
		raw, e := hex.DecodeString(get(pair.name))
		if e != nil || len(raw) != 32 {
			return c, errors.New(pair.name + " must contain a SHA-256 digest")
		}
		copy(pair.dst[:], raw)
		if *pair.dst == ([32]byte{}) {
			return c, errors.New(pair.name + " cannot be zero")
		}
	}
	if c.activationHash == c.dohHash {
		return c, errors.New("activation and DoH credentials must differ")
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
	return c, nil
}
