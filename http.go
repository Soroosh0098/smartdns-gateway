package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func clientIP(r *http.Request) netip.Addr {
	// Only bound to loopback; Caddy explicitly replaces this header.
	ip, _ := netip.ParseAddr(r.Header.Get("X-Client-IP"))
	return ip.Unmap()
}
func (s *service) api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ip := clientIP(r)
	host := s.requestHost(r)
	if host == "" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+host) || (host != s.domain && strings.HasPrefix(r.URL.Path, "/api/admin/")) {
		http.Error(w, "forbidden", 403)
		return
	}
	lane := lanePublic
	dohPath := strings.HasPrefix(r.URL.Path, "/dns-query/")
	code := ""
	if dohPath {
		code = strings.TrimPrefix(r.URL.Path, "/dns-query/")
		if s.validCredential(code, true) {
			lane = laneDoH
		}
	} else if strings.HasPrefix(r.URL.Path, "/api/admin/") && s.adminCredentialValid(r) {
		lane = laneAdmin
	}
	if !s.permitAPI(ip, lane) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit", 429)
		return
	}

	switch {
	case r.URL.Path == "/api/admin/releases":
		s.releaseCheckAPI(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/admin/dashboard/"):
		s.dashboardAPI(w, r)
	case r.URL.Path == "/api/admin/management/adblock/preview":
		s.adblockPreview(w, r)
	case r.URL.Path == "/api/admin/management/client-share":
		s.adminClientShare(w, r)
	case r.Method == "POST" && r.URL.Path == "/api/client/share":
		s.publicClientShare(w, r)
	case r.URL.Path == "/api/admin/gateway" || r.URL.Path == "/api/admin/gateway/preview":
		s.gatewaySettingsAPI(w, r)
	case r.URL.Path == "/api/admin/session/revoke-all":
		s.revokeAdminSessions(w, r)
	case r.URL.Path == "/api/admin/session":
		s.adminSessionAPI(w, r)
	case r.URL.Path == "/api/admin/management/policy/preview" || r.URL.Path == "/api/admin/management/policy/history":
		s.policyInspectionAPI(w, r)
	case r.URL.Path == "/api/admin/management" || r.URL.Path == "/api/admin/management/device" || r.URL.Path == "/api/admin/management/policy" || r.URL.Path == "/api/admin/management/adblock":
		s.managementAPI(w, r)
	case r.Method == "GET" && r.URL.Path == "/api/admin/status":
		s.adminAPI(w, r)
	case r.Method == "GET" && r.URL.Path == "/api/favicon.svg":
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = io.WriteString(w, gatewayLogo)
	case r.Method == "GET" && r.URL.Path == "/api/onboarding.png":
		s.onboardingQR(w)
	case r.Method == "GET" && r.URL.Path == "/api/config":
		config := map[string]any{"hostname": host, "primaryHostname": s.domain, "address": s.ip.String(), "leaseSeconds": int(s.leaseTTL.Seconds()), "adblockEnabled": s.adblock.Load().active()}
		if s.dashboard != nil {
			config["gatewayGeneration"] = s.dashboard.Generation
		}
		if s.ip6.IsValid() {
			config["addressIPv6"] = s.ip6.String()
		}
		jsonReply(w, 200, config)
	case r.Method == "POST" && (r.URL.Path == "/api/activate" || r.URL.Path == "/api/client/status"):
		if !s.permitActivation(ip) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit", 429)
			return
		}
		var req struct{ Code string }
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil {
			jsonReply(w, 403, map[string]any{"ok": false})
			return
		}
		if r.URL.Path == "/api/client/status" {
			profile, ok := s.clientProfile(ip, req.Code)
			if !ok {
				jsonReply(w, 403, map[string]any{"ok": false})
				return
			}
			jsonReply(w, 200, map[string]any{"ok": true, "profile": profile})
			return
		}
		auth, granted := s.activateCredential(ip, req.Code, false)
		if !auth {
			jsonReply(w, 403, map[string]any{"ok": false})
			return
		}
		if !granted {
			jsonReply(w, 429, map[string]any{"ok": false})
			return
		}
		profile, ok := s.clientProfile(ip, req.Code)
		if !ok {
			jsonReply(w, 403, map[string]any{"ok": false})
			return
		}
		jsonReply(w, 200, map[string]any{"ok": true, "leaseSeconds": profile.LeaseSeconds, "permanent": profile.Permanent, "profile": profile})
	case r.Method == "GET" && r.URL.Path == "/api/access":
		jsonReply(w, 200, map[string]any{"active": s.allowed(ip)})
	case r.Method == "POST" && r.URL.Path == "/api/probe":
		if !s.permitProbeCreation(ip) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit", 429)
			return
		}
		token, e := s.newProbe()
		if e != nil {
			jsonReply(w, 429, map[string]any{"error": "try again shortly"})
			return
		}
		jsonReply(w, 200, map[string]any{"token": token})
	case r.Method == "GET" && r.URL.Path == "/api/probe":
		token := r.URL.Query().Get("token")
		jsonReply(w, 200, map[string]any{"connected": len(token) == 32 && s.probeSeen(token, false)})
	case dohPath:
		if lane != laneDoH {
			http.NotFound(w, r)
			return
		}
		var data []byte
		var e error
		if r.Method == "GET" {
			encoded := r.URL.Query().Get("dns")
			if len(encoded) > 6000 {
				http.Error(w, "too large", 413)
				return
			}
			data, e = base64.RawURLEncoding.DecodeString(encoded)
		} else if r.Method == "POST" && r.Header.Get("Content-Type") == "application/dns-message" {
			data, e = io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		} else {
			http.Error(w, "bad request", 400)
			return
		}
		q := new(dns.Msg)
		if e != nil || len(data) > 4096 || q.Unpack(data) != nil {
			http.Error(w, "bad DNS message", 400)
			return
		}
		if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
			http.Error(w, "bad DNS message", 400)
			return
		}
		if !supportedQuestion(q) {
			// A valid credential does not turn an unsupported DNS question into an
			// activation request. Return the DNS refusal without granting a lease.
			b, e := response(q, dns.RcodeRefused).Pack()
			if e != nil {
				http.Error(w, "DNS response error", 502)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(b)
			return
		}
		auth, granted := s.activateCredential(ip, code, true)
		if !auth {
			http.NotFound(w, r)
			return
		}
		if !granted || !s.permitDNS(ip) {
			http.Error(w, "rate limit", 429)
			return
		}
		m := s.resolveFrom(r.Context(), q, ip)
		b, e := m.Pack()
		if e != nil {
			http.Error(w, "DNS response error", 502)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	default:
		http.NotFound(w, r)
	}
}
