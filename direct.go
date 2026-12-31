package main

import (
	"errors"
	"os"
	"strings"
)

// Direct entries are exact hostnames, not suffixes. They override selected relay rules.
func parseDirectHosts(raw []byte, portal string) (map[string]bool, error) {
	if len(raw) > 256*1024 {
		return nil, errors.New("direct-host catalog too large")
	}
	hosts := make(map[string]bool)
	for _, line := range strings.Split(string(raw), "\n") {
		host := canonical(strings.TrimSpace(line))
		if host == "" || strings.HasPrefix(host, "#") {
			continue
		}
		if !validHostname(host) || publicSuffix(host) || host == portal || strings.HasSuffix(host, "."+portal) {
			return nil, errors.New("invalid exact direct hostname")
		}
		hosts[host] = true
	}
	if len(hosts) > 2048 {
		return nil, errors.New("too many direct hosts")
	}
	return hosts, nil
}
func readDirectRaw(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return os.ReadFile(path)
}
