package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxRoamingBytes = 64 * 1024

type roamingGrant struct {
	ID          string `json:"id"`
	IP          string `json:"ip"`
	Until       int64  `json:"until"`
	Fingerprint string `json:"fingerprint"`
}

type roamingFile struct {
	Schema   int            `json:"schema"`
	Revision uint64         `json:"revision"`
	Grants   []roamingGrant `json:"grants"`
}

func grantFingerprint(d deviceCredential, p deviceAccess) string {
	// Hash the already hashed credentials and generation, not plaintext codes.
	b := fmt.Appendf(nil, "%x:%x:%d", d.activation, d.doh, p.Generation)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *service) collectRoamingLocked(now time.Time) map[string]roamingGrant {
	out := make(map[string]roamingGrant)
	for ip, l := range s.leases {
		for id, until := range l.grants {
			d, ok := s.devices[id]
			p := s.devicePolicies[id]
			if !ok || p.Disabled || p.expired(now) || !s.clientAddressAllowed(ip) || !now.Before(until) {
				continue
			}
			out[id] = roamingGrant{ID: id, IP: ip.String(), Until: until.Unix(), Fingerprint: grantFingerprint(d, p)}
		}
	}
	return out
}

func (s *service) storeRoamingLocked(grants map[string]roamingGrant, revision uint64) error {
	if s.roamingPath == "" {
		return nil
	}
	if len(grants) > maxDevices || revision == 0 {
		return errors.New("invalid roaming checkpoint")
	}
	// Never follow a symlink/nonprivate target. The parent is the protected
	// state directory; do not make a journal readable to other users.
	if info, err := os.Lstat(s.roamingPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("invalid roaming file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	list := make([]roamingGrant, 0, len(grants))
	for _, g := range grants {
		list = append(list, g)
	}
	slices.SortFunc(list, func(a, b roamingGrant) int { return strings.Compare(a.ID, b.ID) })
	b, err := json.Marshal(roamingFile{Schema: 1, Revision: revision, Grants: list})
	if err != nil || len(b)+1 > maxRoamingBytes {
		return errors.New("roaming checkpoint too large")
	}
	dir := filepath.Dir(s.roamingPath)
	f, err := os.CreateTemp(dir, ".smartdns-roaming-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.roamingPath); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err == nil {
		err = d.Sync()
		_ = d.Close()
	}
	if err != nil {
		// The rename may have happened but its crash durability is
		// unknown. Do not acknowledge a moved or extended grant.
		s.persistedRevision = 0
		return errors.New("roaming checkpoint directory sync unavailable")
	}
	s.persistedRoaming = maps.Clone(grants)
	s.persistedRevision = revision
	s.roamingLastCheckpoint = time.Now().UTC()
	return nil
}

// A malformed, mismatched, expired or stale checkpoint never grants access.
// A restart may require reactivation; the DNS service itself can still start.
func (s *service) restoreRoamingLocked(now time.Time) {
	if s.roamingPath == "" {
		return
	}
	b, err := readRegularBounded(s.roamingPath, maxRoamingBytes, true)
	if err != nil {
		if _, statErr := os.Lstat(s.roamingPath); !errors.Is(statErr, os.ErrNotExist) {
			appLog.Print("roaming checkpoint ignored; unreadable or not private")
		}
		return
	}
	var f roamingFile
	if decodeStrict(bytes.NewReader(b), &f) != nil || f.Schema != 1 || f.Revision != s.leaseRevision || f.Grants == nil || len(f.Grants) > maxDevices {
		appLog.Print("roaming checkpoint ignored; invalid or mismatched revision")
		return
	}
	seen := map[string]bool{}
	for _, g := range f.Grants {
		if !validDeviceID(g.ID) || seen[g.ID] {
			appLog.Print("roaming checkpoint ignored; duplicate or invalid device")
			return
		}
		seen[g.ID] = true
		ip, err := netip.ParseAddr(g.IP)
		if err != nil || !s.clientAddressAllowed(ip) || g.Until <= 0 || g.Until > maxStaticExpiry {
			appLog.Print("roaming checkpoint ignored; invalid address or expiry")
			return
		}
	}
	s.persistedRoaming = map[string]roamingGrant{}
	s.persistedRevision = f.Revision
	for _, g := range f.Grants {
		d, ok := s.devices[g.ID]
		p := s.devicePolicies[g.ID]
		until := time.Unix(g.Until, 0)
		if !ok || p.Disabled || p.expired(now) || g.Fingerprint != grantFingerprint(d, p) || !now.Before(until) || until.After(p.capExpiry(now.Add(p.ttl(s.leaseTTL)))) {
			continue
		}
		ip, _ := netip.ParseAddr(g.IP)
		// If a static grant already authorizes this exact address, it does
		// not need a simultaneous dynamic grant.
		if static, _, ok := p.staticGrant(now); ok && static == ip {
			continue
		}
		l := s.leaseForLocked(ip)
		l.grants[g.ID] = until
		s.persistedRoaming[g.ID] = g
	}
	s.sweepLocked(now)
	s.roamingRestored = len(s.persistedRoaming)
	appLog.Printf("restored %d valid roaming grants", s.roamingRestored)
}

func (s *service) checkpointActivationLocked(id string, ip netip.Addr, until, now time.Time) error {
	if s.roamingPath == "" || id == legacyDevice {
		return nil
	}
	p := s.devicePolicies[id]
	d, ok := s.devices[id]
	if !ok {
		return errors.New("unknown device")
	}
	old, ok := s.persistedRoaming[id]
	// DoH can refresh access for every request. Persist new/roamed grants
	// synchronously; limit steady-state disk writes to once per minute or
	// a quarter of very short lease lifetimes, whichever is less.
	interval := min(time.Minute, p.ttl(s.leaseTTL)/4)
	if s.persistedRevision == s.leaseRevision && ok && old.IP == ip.String() && old.Fingerprint == grantFingerprint(d, p) && now.Before(time.Unix(old.Until, 0)) && until.Sub(time.Unix(old.Until, 0)) < interval {
		return nil
	}
	if !s.roamingWrites.permit(ip, now, time.Second, 16, 4) {
		return errors.New("roaming checkpoint rate limited")
	}
	next := s.collectRoamingLocked(now)
	next[id] = roamingGrant{ID: id, IP: ip.String(), Until: until.Unix(), Fingerprint: grantFingerprint(d, p)}
	return s.storeRoamingLocked(next, s.leaseRevision)
}
