package main

import (
	"net/http"
	"net/netip"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

// Original gateway mark. Served by the prebuilt binary so existing release
// verifiers still accept the exact archive layout.
const gatewayLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="17" fill="#141b36"/><path d="M32 9 50 19v20L32 51 14 39V19Z" fill="none" stroke="#7cf5ce" stroke-width="3.5" stroke-linejoin="round"/><path d="m22 34 8-14 3 12 9-5-8 16-3-13Z" stroke="#7cf5ce" stroke-width="2.5" stroke-linejoin="round" fill="#7cf5ce"/><circle cx="50" cy="19" r="4" fill="#a8a7ff"/><circle cx="14" cy="39" r="4" fill="#a8a7ff"/></svg>`

func (s *service) onboardingQR(w http.ResponseWriter) {
	// QR contains only the configured public HTTPS gateway. No codes, external
	// request, arbitrary data input, or query parameter is included.
	s.onboardingOnce.Do(func() { s.onboardingPNG, _ = qrcode.Encode("https://"+s.domain+"/", qrcode.Medium, 256) })
	if len(s.onboardingPNG) == 0 {
		http.Error(w, "QR unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(s.onboardingPNG)
}

type clientProfile struct {
	Device       string `json:"device,omitempty"`
	Label        string `json:"label,omitempty"`
	Mode         string `json:"mode"`
	Active       bool   `json:"active"`
	LeaseSeconds int64  `json:"leaseSeconds"`
	Permanent    bool   `json:"permanent"`
	ExpiresAt    int64  `json:"expiresAt,omitempty"`
}

// Exposes only the authenticated activation credential's grant on the
// requesting network. Another device on the same NAT is not this device.
func (s *service) clientProfile(ip netip.Addr, code string) (clientProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.authenticateLocked(code, false)
	if !ok {
		return clientProfile{}, false
	}
	p := s.devicePolicies[id]
	result := clientProfile{Device: id, Label: p.Label, Mode: "device", ExpiresAt: p.ExpiresAt}
	if id == legacyDevice {
		result.Mode = "legacy"
	}
	l := s.leases[ip]
	if l == nil {
		return result, true
	}
	end := l.grants[id]
	if l.static[id].After(end) {
		end = l.static[id]
	}
	if end.Equal(permanentGrant) {
		result.Active = true
		result.Permanent = true
		return result, true
	}
	if n := time.Until(end); n > 0 {
		result.Active = true
		result.LeaseSeconds = int64((n + time.Second - 1) / time.Second)
	}
	return result, true
}
