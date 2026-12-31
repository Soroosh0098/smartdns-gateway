package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

func (s *service) newProbe() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	token := hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, p := range s.probes {
		if !now.Before(p.until) {
			delete(s.probes, k)
		}
	}
	if len(s.probes) >= 1024 {
		return "", errors.New("probe capacity")
	}
	s.probes[token] = probe{until: now.Add(probeTTL)}
	return token, nil
}
func (s *service) probeSeen(token string, mark bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.probes[token]
	if !ok || !time.Now().Before(p.until) {
		return false
	}
	if mark {
		p.seen = true
		s.probes[token] = p
	}
	return p.seen
}
