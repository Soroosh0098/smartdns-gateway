package main

import (
	"sync/atomic"
	"time"
)

type upstreamCounters struct {
	attempts, successes, failures, totalMicros atomic.Uint64
	lastSuccess, lastFailure                   atomic.Int64
}
type upstreamSnapshot struct {
	Endpoint      string     `json:"endpoint"`
	Transport     string     `json:"transport"`
	Attempts      uint64     `json:"attempts"`
	Successes     uint64     `json:"successes"`
	Failures      uint64     `json:"failures"`
	AverageMillis float64    `json:"averageMillis"`
	LastSuccess   *time.Time `json:"lastSuccess,omitempty"`
	LastFailure   *time.Time `json:"lastFailure,omitempty"`
}

func (s *service) upstreamAttempt(i int) {
	if i < len(s.upstreamHealth) {
		s.upstreamHealth[i].attempts.Add(1)
	}
}
func (s *service) upstreamResult(i int, elapsed time.Duration, ok bool) {
	if i >= len(s.upstreamHealth) {
		return
	}
	h := &s.upstreamHealth[i]
	h.totalMicros.Add(uint64(max(0, elapsed.Microseconds())))
	now := time.Now().UnixMilli()
	if ok {
		h.successes.Add(1)
		h.lastSuccess.Store(now)
	} else {
		h.failures.Add(1)
		h.lastFailure.Store(now)
	}
}
func (s *service) upstreamSnapshots() []upstreamSnapshot {
	out := make([]upstreamSnapshot, 0, len(s.upstreams))
	for i, u := range s.upstreams {
		if i >= len(s.upstreamHealth) {
			break
		}
		h := &s.upstreamHealth[i]
		a, b, c := h.attempts.Load(), h.successes.Load(), h.failures.Load()
		row := upstreamSnapshot{Endpoint: u.address, Transport: u.network, Attempts: a, Successes: b, Failures: c}
		if completed := b + c; completed > 0 {
			row.AverageMillis = float64(h.totalMicros.Load()) / float64(completed) / 1000
		}
		if n := h.lastSuccess.Load(); n > 0 {
			at := time.UnixMilli(n).UTC()
			row.LastSuccess = &at
		}
		if n := h.lastFailure.Load(); n > 0 {
			at := time.UnixMilli(n).UTC()
			row.LastFailure = &at
		}
		out = append(out, row)
	}
	return out
}
