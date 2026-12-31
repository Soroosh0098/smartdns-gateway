package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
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
	if !s.permitAPI() {
		http.Error(w, "rate limit", http.StatusTooManyRequests)
		return
	}
	if r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+s.domain {
		http.Error(w, "forbidden", 403)
		return
	}
	switch {
	case r.URL.Path == "/api/admin/management" || r.URL.Path == "/api/admin/management/device" || r.URL.Path == "/api/admin/management/policy":
		s.managementAPI(w, r)
	case r.Method == "GET" && r.URL.Path == "/api/admin/status":
		s.adminAPI(w, r)
	case r.Method == "GET" && r.URL.Path == "/api/config":
		jsonReply(w, 200, map[string]any{"hostname": s.domain, "address": s.ip.String(), "leaseSeconds": int(s.leaseTTL.Seconds())})
	case r.Method == "POST" && r.URL.Path == "/api/activate":
		var req struct{ Code string }
		if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); e != nil {
			jsonReply(w, 403, map[string]any{"ok": false})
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
		jsonReply(w, 200, map[string]any{"ok": true, "leaseSeconds": int(s.leaseTTL.Seconds())})
	case r.Method == "GET" && r.URL.Path == "/api/access":
		jsonReply(w, 200, map[string]any{"active": s.allowed(ip)})
	case r.Method == "POST" && r.URL.Path == "/api/probe":
		token, e := s.newProbe()
		if e != nil {
			jsonReply(w, 429, map[string]any{"error": "try again shortly"})
			return
		}
		jsonReply(w, 200, map[string]any{"token": token})
	case r.Method == "GET" && r.URL.Path == "/api/probe":
		token := r.URL.Query().Get("token")
		jsonReply(w, 200, map[string]any{"connected": len(token) == 32 && s.probeSeen(token, false)})
	case strings.HasPrefix(r.URL.Path, "/dns-query/"):
		code := strings.TrimPrefix(r.URL.Path, "/dns-query/")
		if !s.validCredential(code, true) {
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
		auth, granted := s.activateCredential(ip, code, true)
		if !auth {
			http.NotFound(w, r)
			return
		}
		if !granted || !s.permitDNS(ip) {
			http.Error(w, "rate limit", 429)
			return
		}
		m := s.resolveContext(r.Context(), q)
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
