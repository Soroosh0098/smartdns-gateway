package main

import (
	"crypto/sha256"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	adminSessionCookie   = "__Host-smartdns-admin"
	adminSessionIdle     = 30 * time.Minute
	adminSessionLifetime = 8 * time.Hour
	maxAdminSessions     = 64
)

type adminSession struct {
	expires   time.Time
	idleUntil time.Time
}

type adminSessionStore struct {
	mu       sync.Mutex
	sessions map[[32]byte]adminSession
}

func (a *adminSessionStore) valid(code string, now time.Time, touch bool) bool {
	if len(code) != 64 {
		return false
	}
	key := sha256.Sum256([]byte(code))
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.sessions[key]
	if !ok {
		return false
	}
	if !now.Before(entry.expires) || !now.Before(entry.idleUntil) {
		delete(a.sessions, key)
		return false
	}
	if touch {
		entry.idleUntil = now.Add(adminSessionIdle)
		a.sessions[key] = entry
	}
	return true
}

func (a *adminSessionStore) issue(previous string, now time.Time) (string, bool) {
	code, key, err := freshDeviceCode()
	if err != nil {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessions == nil {
		a.sessions = make(map[[32]byte]adminSession)
	}
	for id, entry := range a.sessions {
		if !now.Before(entry.expires) || !now.Before(entry.idleUntil) {
			delete(a.sessions, id)
		}
	}
	if len(previous) == 64 {
		delete(a.sessions, sha256.Sum256([]byte(previous)))
	}
	if len(a.sessions) >= maxAdminSessions {
		return "", false
	}
	if _, exists := a.sessions[key]; exists {
		return "", false
	}
	a.sessions[key] = adminSession{expires: now.Add(adminSessionLifetime), idleUntil: now.Add(adminSessionIdle)}
	return code, true
}

func (a *adminSessionStore) revoke(code string) {
	if len(code) != 64 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, sha256.Sum256([]byte(code)))
}

func sessionCookieValue(r *http.Request) string {
	cookie, err := r.Cookie(adminSessionCookie)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (s *service) adminAuthenticated(r *http.Request, touch bool) bool {
	if s.adminHash == ([32]byte{}) {
		return false
	}
	// Preserve existing operator CLI bearer authentication; a presented bad
	// bearer cannot silently fall back to a cookie.
	if auth := r.Header.Get("Authorization"); auth != "" {
		code, ok := strings.CutPrefix(auth, "Bearer ")
		return ok && matchToken(code, s.adminHash)
	}
	// Same-site sibling origins may still send Strict cookies. Browser
	// metadata supplies a second check even for read requests.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	// Strict cookies alone do not protect against a same-site sibling origin.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != "https://"+s.domain {
		return false
	}
	return s.adminSessions.valid(sessionCookieValue(r), time.Now(), touch)
}

func adminCookie(value string, clear bool) *http.Cookie {
	cookie := &http.Cookie{Name: adminSessionCookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if clear {
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0)
	}
	return cookie
}

func (s *service) adminSessionAPI(w http.ResponseWriter, r *http.Request) {
	if s.adminHash == ([32]byte{}) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", 405)
		return
	}
	if r.Header.Get("Origin") != "https://"+s.domain {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Method == http.MethodDelete {
		s.adminSessions.revoke(sessionCookieValue(r))
		http.SetCookie(w, adminCookie("", true))
		jsonReply(w, 200, map[string]bool{"ok": true})
		return
	}
	if !s.adminLoginAttempts.permit(clientIP(r), time.Now(), time.Minute, 64, 8) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate limit", 429)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var req struct {
		Code string `json:"code"`
	}
	if err != nil || media != "application/json" || decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil || !matchToken(req.Code, s.adminHash) {
		http.Error(w, "unauthorized", 401)
		return
	}
	code, ok := s.adminSessions.issue(sessionCookieValue(r), time.Now())
	if !ok {
		http.Error(w, "session unavailable", 503)
		return
	}
	http.SetCookie(w, adminCookie(code, false))
	jsonReply(w, 200, map[string]bool{"ok": true})
}

func (s *service) revokeAdminSessions(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON POST required", 405)
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil || !req.Confirm {
		http.Error(w, "confirmation required", 400)
		return
	}
	s.adminSessions.mu.Lock()
	n := len(s.adminSessions.sessions)
	clear(s.adminSessions.sessions)
	s.adminSessions.mu.Unlock()
	if s.dashboardReady() {
		s.management.mu.Lock()
		if !s.runtimeAudit("sessions-revoke", s.management.state.Revision) {
			appLog.Print("sessions revoked; operation audit unavailable")
		}
		s.management.mu.Unlock()
	}
	http.SetCookie(w, adminCookie("", true))
	jsonReply(w, 200, map[string]any{"revoked": n})
}
