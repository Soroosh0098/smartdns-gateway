package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdminSessionLifecycle(t *testing.T) {
	s, code, _ := managedFixture(t, true)
	origin := "https://" + s.domain
	call := func(method, path, body, requestOrigin string, cookie *http.Cookie, bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		r.Header.Set("X-Client-IP", "8.8.8.8")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	login := func(c string, old *http.Cookie) *httptest.ResponseRecorder {
		return call("POST", "/api/admin/session", fmt.Sprintf(`{"code":%q}`, c), origin, old, "")
	}
	if w := call("POST", "/api/admin/session", fmt.Sprintf(`{"code":%q}`, code), "", nil, ""); w.Code != 403 {
		t.Fatalf("missing origin: %d", w.Code)
	}
	if w := login(strings.Repeat("a", 64), nil); w.Code != 401 {
		t.Fatalf("bad token: %d", w.Code)
	}
	w := login(code, nil)
	if w.Code != 200 {
		t.Fatalf("login %d", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing session cookie")
	}
	c := cookies[0]
	if c.Name != adminSessionCookie || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.Value == code || len(c.Value) != 64 || c.MaxAge != 0 {
		t.Fatal("unsafe cookie")
	}
	if strings.Contains(w.Body.String(), code) || strings.Contains(w.Body.String(), c.Value) {
		t.Fatal("credential in response body")
	}
	for i := 0; i < 2; i++ {
		if w = call("GET", "/api/admin/status", "", "", c, ""); w.Code != 200 {
			t.Fatalf("refresh status %d", w.Code)
		}
	}
	if w = call("GET", "/api/admin/status", "", "", c, strings.Repeat("f", 64)); w.Code != 401 {
		t.Fatal("invalid bearer fell back to cookie")
	}
	if w = call("GET", "/api/admin/status", "", "", nil, code); w.Code != 200 {
		t.Fatal("operator bearer rejected")
	}
	payload := `{"revision":1,"action":"add","id":"fixture"}`
	if w = call("POST", "/api/admin/management/device", payload, "", c, ""); w.Code != 401 {
		t.Fatal("cookie write without origin accepted")
	}
	if w = call("POST", "/api/admin/management/device", payload, "https://other.example.net", c, ""); w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	if w = call("POST", "/api/admin/management/device", payload, origin, c, ""); w.Code != 200 {
		t.Fatalf("same origin cookie write %d", w.Code)
	}
	r := httptest.NewRequest("GET", "/api/admin/status", nil)
	r.AddCookie(c)
	r.Header.Set("Sec-Fetch-Site", "same-site")
	cross := httptest.NewRecorder()
	s.api(cross, r)
	if cross.Code != 401 {
		t.Fatal("sibling origin cookie accepted")
	}
	// Reauthentication rotates the cookie and invalidates the old identifier.
	w = login(code, c)
	if w.Code != 200 {
		t.Fatalf("rotation %d", w.Code)
	}
	c2 := w.Result().Cookies()[0]
	if c2.Value == c.Value {
		t.Fatal("session not rotated")
	}
	if w = call("GET", "/api/admin/status", "", "", c, ""); w.Code != 401 {
		t.Fatal("rotated cookie still valid")
	}
	if w = call("DELETE", "/api/admin/session", "", "", c2, ""); w.Code != 403 {
		t.Fatal("logout without origin accepted")
	}
	w = call("DELETE", "/api/admin/session", "", origin, c2, "")
	if w.Code != 200 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("session cookie not cleared")
	}
	if w = call("GET", "/api/admin/status", "", "", c2, ""); w.Code != 401 {
		t.Fatal("revoked cookie accepted")
	}
}

func TestAdminSessionExpiryAndBound(t *testing.T) {
	var a adminSessionStore
	now := time.Now()
	c, ok := a.issue("", now)
	if !ok || !a.valid(c, now, true) {
		t.Fatal("could not create")
	}
	if a.valid(c, now.Add(adminSessionIdle), false) {
		t.Fatal("expired idle session accepted")
	}
	c, ok = a.issue("", now)
	if !ok {
		t.Fatal("could not renew")
	}
	for n := 15 * time.Minute; n < adminSessionLifetime; n += 15 * time.Minute {
		if !a.valid(c, now.Add(n), true) {
			t.Fatal("active session ended early")
		}
	}
	if a.valid(c, now.Add(adminSessionLifetime), true) {
		t.Fatal("absolute expiry not enforced")
	}
	for i := 0; i < maxAdminSessions; i++ {
		if _, ok = a.issue("", now); !ok {
			t.Fatal("premature capacity failure")
		}
	}
	if _, ok = a.issue("", now); ok {
		t.Fatal("session cap exceeded")
	}
	if _, ok = a.issue("", now.Add(adminSessionIdle)); !ok {
		t.Fatal("expired sessions did not prune")
	}
}

func TestAdminSessionLoginRateLimit(t *testing.T) {
	s, _, _ := managedFixture(t, true)
	for i := 0; i < 9; i++ {
		r := httptest.NewRequest("POST", "/api/admin/session", strings.NewReader(`{"code":"bad"}`))
		r.Header.Set("Origin", "https://"+s.domain)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Client-IP", "9.9.9.9")
		w := httptest.NewRecorder()
		s.api(w, r)
		want := 401
		if i == 8 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("attempt %d gave %d instead of %d", i, w.Code, want)
		}
	}
}
