package main

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Only coarse latency buckets and result counts, never names, sources, or
// individual request timestamps. Snapshot totals are coherent under load.
var resolutionBounds = [...]time.Duration{time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2500 * time.Millisecond, 6 * time.Second}

type resolutionMetrics struct {
	mu                                sync.Mutex
	buckets                           [len(resolutionBounds) + 1]uint64
	totalMicros                       uint64
	serverFailures, refused, nxdomain uint64
}
type resolutionSnapshot struct {
	Samples          uint64  `json:"samples"`
	AverageMillis    float64 `json:"averageMillis"`
	P95UpperMillis   *int64  `json:"p95UpperMillis,omitempty"`
	P95Overflow      bool    `json:"p95Overflow"`
	ServerFailures   uint64  `json:"serverFailures"`
	Refused          uint64  `json:"refused"`
	NXDomain         uint64  `json:"nxDomain"`
	Busy             uint64  `json:"busy"`
	ActiveUpstream   int     `json:"activeUpstream"`
	UpstreamCapacity int     `json:"upstreamCapacity"`
}

func (m *resolutionMetrics) record(elapsed time.Duration, result *dns.Msg) {
	if result == nil {
		return
	}
	bucket := len(resolutionBounds)
	for i, b := range resolutionBounds {
		if elapsed <= b {
			bucket = i
			break
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buckets[bucket]++
	m.totalMicros += uint64(max(0, elapsed.Microseconds()))
	switch result.Rcode {
	case dns.RcodeServerFailure:
		m.serverFailures++
	case dns.RcodeRefused:
		m.refused++
	case dns.RcodeNameError:
		m.nxdomain++
	}
}
func (m *resolutionMetrics) snapshot() resolutionSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := resolutionSnapshot{ServerFailures: m.serverFailures, Refused: m.refused, NXDomain: m.nxdomain}
	for _, n := range m.buckets {
		s.Samples += n
	}
	if s.Samples == 0 {
		return s
	}
	s.AverageMillis = float64(m.totalMicros) / float64(s.Samples) / 1000
	rank := s.Samples - s.Samples/20 // ceiling of 95%
	var seen uint64
	for i, n := range m.buckets {
		seen += n
		if seen < rank {
			continue
		}
		if i == len(resolutionBounds) {
			s.P95Overflow = true
		} else {
			v := resolutionBounds[i].Milliseconds()
			s.P95UpperMillis = &v
		}
		break
	}
	return s
}
func (s *service) resolutionSnapshot() resolutionSnapshot {
	v := s.resolution.snapshot()
	v.Busy = s.dnsBusy.Load()
	v.ActiveUpstream = len(s.dnsSlots)
	v.UpstreamCapacity = cap(s.dnsSlots)
	return v
}
