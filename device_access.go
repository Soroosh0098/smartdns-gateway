package main

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var permanentGrant = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

const maxStaticExpiry = int64(4102444800) // 2100-01-01 UTC

// Access settings are separate from credential hashes. A configured policy
// generation changes on each edit, preventing old roaming grants from
// silently returning after disable/re-enable or policy changes.
type deviceAccess struct {
	ID           string `json:"id"`
	Generation   uint64 `json:"generation"`
	Label        string `json:"label,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
	LeaseSeconds int64  `json:"leaseSeconds,omitempty"`
	StaticIP     string `json:"staticIp,omitempty"`
	StaticUntil  int64  `json:"staticUntil,omitempty"`
	ExpiresAt    int64  `json:"expiresAt,omitempty"`
	SealedCodes  string `json:"sealedCodes,omitempty"`
}

type accessEdit struct {
	Label        string `json:"label"`
	Disabled     bool   `json:"disabled"`
	LeaseSeconds int64  `json:"leaseSeconds"`
	StaticIP     string `json:"staticIp"`
	StaticUntil  int64  `json:"staticUntil"`
	ExpiresAt    *int64 `json:"expiresAt,omitempty"`
	DurationDays int    `json:"durationDays,omitempty"`
}

func normalizeAccess(list []deviceAccess, devices map[string]deviceCredential, revision uint64) ([]deviceAccess, map[string]deviceAccess, error) {
	if len(list) > maxDevices {
		return nil, nil, errors.New("too many access policies")
	}
	out := slices.Clone(list)
	policies := make(map[string]deviceAccess, len(out))
	staticIPs := make(map[netip.Addr]bool)
	for i, p := range out {
		if _, ok := devices[p.ID]; !ok || !validDeviceID(p.ID) || p.Generation > revision {
			return nil, nil, errors.New("invalid access device")
		}
		if p.Generation == 0 && (p.Disabled || p.LeaseSeconds != 0 || p.StaticIP != "" || p.StaticUntil != 0 || p.ExpiresAt != 0 || p.SealedCodes != "") {
			return nil, nil, errors.New("access policy requires a generation")
		}
		if _, ok := policies[p.ID]; ok {
			return nil, nil, errors.New("duplicate access device")
		}
		if p.ExpiresAt < 0 || p.ExpiresAt > maxStaticExpiry || len(p.SealedCodes) > 256 {
			return nil, nil, errors.New("invalid client expiry or sealed credentials")
		}
		p.Label = strings.TrimSpace(p.Label)
		if !utf8.ValidString(p.Label) || len(p.Label) > 96 {
			return nil, nil, errors.New("invalid device label")
		}
		for _, c := range p.Label {
			if unicode.IsControl(c) || (unicode.Is(unicode.Cf, c) && c != '\u200c' && c != '\u200d') {
				return nil, nil, errors.New("invalid device label")
			}
		}
		if p.LeaseSeconds != 0 && (p.LeaseSeconds < 60 || p.LeaseSeconds > 86400) {
			return nil, nil, errors.New("invalid device lease duration")
		}
		if p.StaticIP != "" {
			ip, err := netip.ParseAddr(p.StaticIP)
			if err != nil || !ip.Is4() || !publicIP(ip) || staticIPs[ip] {
				return nil, nil, errors.New("invalid or duplicate static IPv4")
			}
			p.StaticIP = ip.String()
			staticIPs[ip] = true
			if p.StaticUntil < 0 || p.StaticUntil > maxStaticExpiry {
				return nil, nil, errors.New("invalid static expiry")
			}
		} else if p.StaticUntil != 0 {
			return nil, nil, errors.New("expiry without static IPv4")
		}
		out[i] = p
		policies[p.ID] = p
	}
	slices.SortFunc(out, func(a, b deviceAccess) int { return strings.Compare(a.ID, b.ID) })
	if len(out) == 0 {
		out = nil
	}
	return out, policies, nil
}

func (p deviceAccess) ttl(fallback time.Duration) time.Duration {
	if p.LeaseSeconds > 0 {
		return time.Duration(p.LeaseSeconds) * time.Second
	}
	return fallback
}

func (p deviceAccess) expired(now time.Time) bool {
	return p.ExpiresAt != 0 && !now.Before(time.Unix(p.ExpiresAt, 0))
}
func (p deviceAccess) capExpiry(end time.Time) time.Time {
	if p.ExpiresAt != 0 && time.Unix(p.ExpiresAt, 0).Before(end) {
		return time.Unix(p.ExpiresAt, 0)
	}
	return end
}

func (p deviceAccess) staticGrant(now time.Time) (netip.Addr, time.Time, bool) {
	if p.Disabled || p.expired(now) || p.StaticIP == "" {
		return netip.Addr{}, time.Time{}, false
	}
	ip, err := netip.ParseAddr(p.StaticIP)
	if err != nil || !publicIP(ip) {
		return netip.Addr{}, time.Time{}, false
	}
	end := permanentGrant
	if p.StaticUntil != 0 {
		end = time.Unix(p.StaticUntil, 0)
	}
	end = p.capExpiry(end)
	return ip, end, now.Before(end)
}

func (s *service) leaseForLocked(ip netip.Addr) *lease {
	l := s.leases[ip]
	if l == nil {
		l = &lease{grants: map[string]time.Time{}, static: map[string]time.Time{}}
		s.leases[ip] = l
	}
	if l.grants == nil {
		l.grants = map[string]time.Time{}
	}
	if l.static == nil {
		l.static = map[string]time.Time{}
	}
	return l
}

// Rebuild static access and invalidate changed device grants as one locked
// operation. Existing connections survive only while some grant authorizes
// that address. No static grant is implicitly transferred to a new device.
func (s *service) replaceAccessLocked(next map[string]deviceCredential, policies map[string]deviceAccess, revision uint64) {
	now := time.Now()
	for _, l := range s.leases {
		for id := range l.grants {
			d, ok := next[id]
			if !ok || s.devices[id] != d || policies[id].Disabled || policies[id].expired(now) || s.devicePolicies[id].Generation != policies[id].Generation {
				delete(l.grants, id)
			}
		}
		clear(l.static)
	}
	s.devices = maps.Clone(next)
	s.devicePolicies = maps.Clone(policies)
	s.leaseRevision = revision
	for id, p := range s.devicePolicies {
		if ip, until, ok := p.staticGrant(now); ok && ip != s.ip {
			s.leaseForLocked(ip).static[id] = until
		}
	}
	s.sweepLocked(now)
	// Managed state was committed first. If checkpointing fails, the old
	// journal's revision no longer matches and restart drops dynamic grants.
	if s.roamingPath != "" {
		if err := s.storeRoamingLocked(s.collectRoamingLocked(now), revision); err != nil {
			s.roamingCheckpointFailures++
			appLog.Print("roaming checkpoint unavailable; uncommitted leases will not survive restart")
		}
	}
}
