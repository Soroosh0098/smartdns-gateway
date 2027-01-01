package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"runtime/metrics"
	"sort"
	"time"
)

func adminConflicts(hash [32]byte, devices map[string]deviceCredential) bool {
	if hash == ([32]byte{}) {
		return false
	}
	for _, d := range devices {
		if d.activation == hash || d.doh == hash {
			return true
		}
	}
	return false
}
func adminToken(out io.Writer) error {
	code, digest, e := freshDeviceCode()
	if e != nil {
		return e
	}
	_, e = fmt.Fprintf(out, "Admin code: %s\nADMIN_SHA256=%s\nStore the code privately; set the hash in .env and recreate only the resolver.\n", code, hex.EncodeToString(digest[:]))
	return e
}

type adminDevice struct {
	ID            string `json:"id"`
	Active        bool   `json:"active"`
	ExpiresIn     int64  `json:"expiresIn"`
	Label         string `json:"label,omitempty"`
	Disabled      bool   `json:"disabled"`
	StaticActive  bool   `json:"staticActive"`
	Permanent     bool   `json:"permanent"`
	RoamingActive bool   `json:"roamingActive"`
}
type cacheStatus struct {
	Entries        int    `json:"entries"`
	Capacity       int    `json:"capacity"`
	Hits           uint64 `json:"hits"`
	Misses         uint64 `json:"misses"`
	EstimatedBytes int    `json:"estimatedBytes"`
}
type adminStatus struct {
	Version                   string             `json:"version"`
	StartedAt                 time.Time          `json:"startedAt"`
	SampledAt                 time.Time          `json:"sampledAt"`
	HeapBytes                 uint64             `json:"heapBytes"`
	RuntimeMemoryBytes        uint64             `json:"runtimeMemoryBytes"`
	Goroutines                uint64             `json:"goroutines"`
	Uptime                    int64              `json:"uptime"`
	DeviceMode                bool               `json:"deviceMode"`
	Devices                   []adminDevice      `json:"devices"`
	ActiveNetworks            int                `json:"activeNetworks"`
	ActiveRelays              int                `json:"activeRelays"`
	DomainRules               int                `json:"domainRules"`
	PolicyRules               int                `json:"policyRules"`
	DenyRules                 int                `json:"denyRules"`
	UpstreamMode              string             `json:"upstreamMode"`
	UpstreamCount             int                `json:"upstreamCount"`
	UpstreamHealth            []upstreamSnapshot `json:"upstreamHealth"`
	Certificate               certificateSummary `json:"certificate"`
	Queries                   uint64             `json:"queries"`
	UpstreamAttempts          uint64             `json:"upstreamAttempts"`
	UpstreamSuccesses         uint64             `json:"upstreamSuccesses"`
	UpstreamFailures          uint64             `json:"upstreamFailures"`
	Cache                     cacheStatus        `json:"cache"`
	Resolution                resolutionSnapshot `json:"resolution"`
	HTTPRateLimited           uint64             `json:"httpRateLimited"`
	ProbeRateLimited          uint64             `json:"probeRateLimited"`
	ActivationRateLimited     uint64             `json:"activationRateLimited"`
	RoamingPersistent         bool               `json:"roamingPersistent"`
	RoamingRestored           int                `json:"roamingRestored"`
	RoamingCheckpointFailures uint64             `json:"roamingCheckpointFailures"`
	RoamingLastCheckpoint     *time.Time         `json:"roamingLastCheckpoint,omitempty"`
}

func (s *service) adminStatus(now time.Time) adminStatus {
	x := adminStatus{Version: version, Uptime: int64(now.Sub(s.started).Seconds()), Devices: []adminDevice{}, UpstreamCount: len(s.upstreams), Queries: s.queries.Load(), UpstreamAttempts: s.upstreamAttempts.Load(), UpstreamSuccesses: s.upstreamSuccesses.Load(), UpstreamFailures: s.upstreamFailures.Load()}
	x.StartedAt = s.started.UTC()
	x.SampledAt = now.UTC()
	runtimeSamples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}, {Name: "/sched/goroutines:goroutines"}}
	metrics.Read(runtimeSamples)
	if runtimeSamples[0].Value.Kind() == metrics.KindUint64 {
		x.HeapBytes = runtimeSamples[0].Value.Uint64()
	}
	if runtimeSamples[1].Value.Kind() == metrics.KindUint64 && runtimeSamples[2].Value.Kind() == metrics.KindUint64 {
		total, released := runtimeSamples[1].Value.Uint64(), runtimeSamples[2].Value.Uint64()
		if total >= released {
			x.RuntimeMemoryBytes = total - released
		}
	}
	if runtimeSamples[3].Value.Kind() == metrics.KindUint64 {
		x.Goroutines = runtimeSamples[3].Value.Uint64()
	}
	x.UpstreamHealth = s.upstreamSnapshots()
	x.Resolution = s.resolutionSnapshot()
	cert, _ := s.certCache.get(now, s.domain, s.loadCertificate)
	x.Certificate = summarizeCertificate(cert, s.domain, now)
	x.HTTPRateLimited = s.httpRateLimited.Load()
	x.ProbeRateLimited = s.probeRateLimited.Load()
	x.ActivationRateLimited = s.activationRateLimited.Load()
	if len(s.upstreams) > 0 {
		x.UpstreamMode = s.upstreams[0].network
	}
	s.domainMu.RLock()
	x.DomainRules = len(s.ruleIndex.relaySuffix) + len(s.ruleIndex.relayHost)
	x.DenyRules = len(s.ruleIndex.denyHost) + len(s.ruleIndex.denySuffix)
	x.PolicyRules = x.DomainRules + x.DenyRules + len(s.ruleIndex.directHost) + len(s.ruleIndex.directSuffix)
	s.domainMu.RUnlock()
	s.mu.Lock()
	x.DeviceMode = s.devices != nil
	x.RoamingPersistent = s.roamingPath != ""
	x.RoamingRestored = s.roamingRestored
	x.RoamingCheckpointFailures = s.roamingCheckpointFailures
	if !s.roamingLastCheckpoint.IsZero() {
		at := s.roamingLastCheckpoint
		x.RoamingLastCheckpoint = &at
	}
	active := map[string]time.Time{}
	static := map[string]bool{}
	roaming := map[string]bool{}
	for ip, l := range s.leases {
		if now.Before(l.until) {
			x.ActiveNetworks++
			x.ActiveRelays += len(s.relayConns[ip])
		}
		for id, until := range l.grants {
			if now.Before(until) {
				roaming[id] = true
				if until.After(active[id]) {
					active[id] = until
				}
			}
		}
		for id, until := range l.static {
			if now.Before(until) {
				static[id] = true
				if until.After(active[id]) {
					active[id] = until
				}
			}
		}
	}
	for id := range s.devices {
		p := s.devicePolicies[id]
		entry := adminDevice{ID: id, Label: p.Label, Disabled: p.Disabled, StaticActive: static[id], RoamingActive: roaming[id]}
		if until, ok := active[id]; ok {
			entry.Active = true
			entry.Permanent = until.Equal(permanentGrant)
			if !entry.Permanent {
				entry.ExpiresIn = int64(until.Sub(now).Seconds())
			}
		}
		x.Devices = append(x.Devices, entry)
	}
	s.mu.Unlock()
	sort.Slice(x.Devices, func(i, j int) bool { return x.Devices[i].ID < x.Devices[j].ID })
	if s.cache != nil {
		s.cache.mu.Lock()
		x.Cache = cacheStatus{len(s.cache.entries), s.cache.capacity, s.cache.hits, s.cache.misses, s.cache.cost}
		s.cache.mu.Unlock()
	}
	return x
}
func (s *service) adminAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	jsonReply(w, http.StatusOK, s.adminStatus(time.Now()))
}
