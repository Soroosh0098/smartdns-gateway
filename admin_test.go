package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestAdminStatusAuthorizationAndPrivacy(t *testing.T) {
	a, d, device := testDevice('a')
	admin, _, secret := testDevice('e')
	s := deviceFixture(map[string]deviceCredential{"phone": device})
	ip := netip.MustParseAddr("8.8.4.4")
	s.activateCredential(ip, a, false)
	request := func(code, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/admin/status", nil)
		r.Header.Set("Origin", origin)
		if code != "" {
			r.Header.Set("Authorization", "Bearer "+code)
		}
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	if w := request(admin, ""); w.Code != 404 {
		t.Errorf("disabled admin returned %d", w.Code)
	}
	s.adminHash = secret.activation
	for _, code := range []string{"", a, d, strings.Repeat("f", 64)} {
		if w := request(code, ""); w.Code != 401 {
			t.Errorf("non-admin credentials accepted: %d", w.Code)
		}
	}
	if w := request(admin, "https://foreign.example.org"); w.Code != 403 {
		t.Error("cross-origin access accepted")
	}
	w := request(admin, "")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authorized admin failed: %d", w.Code)
	}
	body := w.Body.String()
	for _, forbidden := range []string{ip.String(), admin, a, d, "activation_sha256", "doh_sha256"} {
		if strings.Contains(body, forbidden) {
			t.Error("admin status leaked address or credential")
		}
	}
	var status adminStatus
	if e := json.Unmarshal(w.Body.Bytes(), &status); e != nil || len(status.Devices) != 1 || status.Devices[0].ID != "phone" || !status.Devices[0].Active || status.ActiveNetworks != 1 {
		t.Errorf("incorrect status: %+v, %v", status, e)
	}
	if s.replaceDevices(map[string]deviceCredential{"bad": secret}) {
		t.Error("device could reuse admin hash")
	}
	if !s.allowed(ip) {
		t.Error("conflicting catalog invalidated old access")
	}
}
func TestAdminCredentialDistinct(t *testing.T) {
	e := validEnv()
	e["ADMIN_SHA256"] = e["ACTIVATION_SHA256"]
	if _, err := loadConfig(func(k string) string { return e[k] }); err == nil {
		t.Error("shared admin/activation digest accepted")
	}
	e["ADMIN_SHA256"] = "invalid"
	if _, err := loadConfig(func(k string) string { return e[k] }); err == nil {
		t.Error("invalid admin digest accepted")
	}
}
