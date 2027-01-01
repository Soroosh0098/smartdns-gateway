package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestClientShareExpiryRenewal(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	req := func(method, path, body string) *httptest.ResponseRecorder {
		return managedCall(s, admin, method, path, body)
	}
	now := time.Now()
	end := now.Add(90 * time.Second).Unix()
	add := mustManagement(t, req("POST", "/device", fmt.Sprintf(`{"revision":1,"action":"add","id":"one","access":{"label":"Client one","expiresAt":%d,"staticIp":"1.1.1.1"}}`, end)), 200)
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(add.Codes.Activation)) || bytes.Contains(raw, []byte(add.Codes.DoH)) {
		t.Fatal("plaintext stored")
	}
	if bytes.Contains(req("GET", "", "").Body.Bytes(), []byte("sealedCodes")) {
		t.Fatal("ciphertext exposed in catalog")
	}
	s = restartManaged(t, s, path)
	response := req("POST", "/client-share", `{"id":"one"}`)
	var share clientShare
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &share) != nil || share.Codes != *add.Codes || len(share.QR) < 20 || !strings.HasSuffix(share.Link, "/#client="+add.Codes.Activation) {
		t.Fatal("share missing")
	}
	if managedCall(s, "bad", "POST", "/client-share", `{"id":"one"}`).Code != 401 {
		t.Fatal("unauthorized reveal")
	}
	public := func(code string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/client/share", strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Client-IP", "8.8.8.8")
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	if p := public(add.Codes.Activation); p.Code != 200 || !strings.Contains(p.Body.String(), add.Codes.DoH) {
		t.Fatal("personal link failed")
	}
	if public(add.Codes.DoH).Code != 403 {
		t.Fatal("DoH code accepted as activation")
	}
	ip := netip.MustParseAddr("8.8.8.8")
	if _, ok := s.activateCredential(ip, add.Codes.Activation, false); !ok {
		t.Fatal("activation failed")
	}
	if s.leases[ip].until.Unix() != end || s.leases[netip.MustParseAddr("1.1.1.1")].until.Unix() != end {
		t.Fatal("subscription not capping grants")
	}
	mustManagement(t, req("POST", "/device", `{"revision":2,"action":"renew","id":"one","access":{"durationDays":30}}`), 200)
	if p := s.devicePolicies["one"]; p.ExpiresAt != end+30*86400 || !s.allowed(ip) {
		t.Fatal("renewal changed existing access or wrong expiry")
	}
	if !s.validCredential(add.Codes.DoH, true) {
		t.Fatal("renewal rotated code")
	}
	// Simulate expiration without waiting or making the production clock mutable.
	s.mu.Lock()
	p := s.devicePolicies["one"]
	p.ExpiresAt = time.Now().Add(-time.Second).Unix()
	s.devicePolicies["one"] = p
	s.mu.Unlock()
	if s.validCredential(add.Codes.Activation, false) || s.validCredential(add.Codes.DoH, true) {
		t.Fatal("expired credentials accepted")
	}
	if _, _, ok := p.staticGrant(time.Now()); ok {
		t.Fatal("expired static grant accepted")
	}
	if public(add.Codes.Activation).Code != 403 {
		t.Fatal("expired profile exposed")
	}
}
func TestClientSealBoundToIdentity(t *testing.T) {
	_, _, d := testDevice('a')
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	_, _, d2 := testDevice('b')
	d.doh = d2.activation
	admin := [32]byte{1}
	sealed, e := sealClientCodes(admin, "one", generatedCodes{a, b})
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := openClientCodes(admin, "two", sealed, d); ok {
		t.Fatal("cross-client ciphertext accepted")
	}
	if _, ok := openClientCodes([32]byte{2}, "one", sealed, d); ok {
		t.Fatal("wrong key accepted")
	}
	if _, ok := openClientCodes(admin, "one", sealed, d); !ok {
		t.Fatal("valid encrypted codes rejected")
	}
}

func TestImportLegacySharingPreservesCredentialsAndGrant(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	ac, dc, d := testDevice('a')
	st := s.management.state
	st.Devices = []deviceEntry{{"legacy", fmt.Sprintf("%x", d.activation), fmt.Sprintf("%x", d.doh)}}
	if err := writeManaged(path, st, false); err != nil {
		t.Fatal(err)
	}
	s = restartManaged(t, s, path)
	ip := netip.MustParseAddr("8.8.8.8")
	if _, ok := s.activateCredential(ip, ac, false); !ok {
		t.Fatal("legacy activation failed")
	}
	reveal := func(code string) *httptest.ResponseRecorder {
		return managedCall(s, code, "POST", "/client-share", `{"id":"legacy"}`)
	}
	if reveal(admin).Code != 404 {
		t.Fatal("hash-only credentials unexpectedly recoverable")
	}
	old := s.leases[ip].until
	request := func(doh string) *httptest.ResponseRecorder {
		return managedCall(s, admin, "POST", "/device", fmt.Sprintf(`{"revision":1,"action":"share-import","id":"legacy","codes":{"activation":%q,"doh":%q}}`, ac, doh))
	}
	if request(ac).Code != 400 || s.management.state.Revision != 1 {
		t.Fatal("wrong code mutated state")
	}
	mustManagement(t, request(dc), 200)
	if !s.allowed(ip) || !old.Equal(s.leases[ip].until) || !s.validCredential(dc, true) {
		t.Fatal("import changed access")
	}
	if reveal(admin).Code != 200 {
		t.Fatal("imported codes not revealable")
	}
	s = restartManaged(t, s, path)
	if !s.allowed(ip) || reveal(admin).Code != 200 {
		t.Fatal("import or grant did not survive restart")
	}
}
