package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func managedFixture(t *testing.T, writes bool) (*service, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if e := initializeManaged(path); e != nil {
		t.Fatal(e)
	}
	if e := initializeManaged(path); e == nil {
		t.Fatal("overwrote state")
	}
	token, _, d := testDevice('e')
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["ADMIN_SHA256"] = hex.EncodeToString(d.activation[:])
	env["MANAGED_STATE_PATH"] = path
	env["DIRECT_HOSTS_PATH"] = "/not/a/real/file"
	if writes {
		env["MANAGEMENT_WRITE_ENABLED"] = "true"
	}
	cfg, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	return makeService(cfg, nil), token, path
}
func managedCall(s *service, token, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/admin/management"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.api(w, r)
	return w
}
func mustManagement(t *testing.T, w *httptest.ResponseRecorder, status int) managementResponse {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d expected %d: %s", w.Code, status, w.Body.String())
	}
	var rsp managementResponse
	if status == 200 {
		if e := json.Unmarshal(w.Body.Bytes(), &rsp); e != nil {
			t.Fatal(e)
		}
	}
	return rsp
}
func TestManagedLifecycle(t *testing.T) {
	s, token, path := managedFixture(t, true)
	req := func(method, path, body string) *httptest.ResponseRecorder {
		return managedCall(s, token, method, path, body)
	}
	mustManagement(t, managedCall(s, "invalid", "GET", "", ""), 401)
	add := mustManagement(t, req("POST", "/device", `{"revision":1,"action":"add","id":"phone"}`), 200)
	if add.Revision != 2 || add.Codes == nil || len(add.Codes.Activation) != 64 || add.Codes.Activation == add.Codes.DoH {
		t.Fatal("invalid codes")
	}
	ip := netip.MustParseAddr("8.8.4.4")
	if auth, granted := s.activateCredential(ip, add.Codes.Activation, false); !auth || !granted {
		t.Fatal("new code failed")
	}
	if !s.allowed(ip) {
		t.Fatal("lease absent")
	}
	mustManagement(t, req("PUT", "/policy", `{"revision":2,"domains":["Example.com","a.example.com"],"directHosts":["www.example.com"]}`), 200)
	if !s.selected("api.example.com") || s.selected("www.example.com") {
		t.Fatal("policy mismatch")
	}
	mustManagement(t, req("PUT", "/policy", `{"revision":3,"domains":["other.example.org"],"directHosts":["com"]}`), 400)
	if !s.selected("api.example.com") {
		t.Fatal("invalid policy changed state")
	}
	mustManagement(t, req("POST", "/device", `{"revision":2,"action":"revoke","id":"phone"}`), 409)
	rotate := mustManagement(t, req("POST", "/device", `{"revision":3,"action":"rotate","id":"phone"}`), 200)
	if s.allowed(ip) || s.validCredential(add.Codes.Activation, false) || s.validCredential(add.Codes.DoH, true) || !s.validCredential(rotate.Codes.DoH, true) {
		t.Fatal("rotation did not invalidate old access")
	}
	if auth, granted := s.activateCredential(ip, rotate.Codes.DoH, true); !auth || !granted {
		t.Fatal("rotated code failed")
	}
	snap := req("GET", "", "")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{token, add.Codes.Activation, add.Codes.DoH, rotate.Codes.Activation, rotate.Codes.DoH, ip.String()} {
		if bytes.Contains(raw, []byte(secret)) || strings.Contains(snap.Body.String(), secret) {
			t.Fatal("secret or IP leaked")
		}
	}
	if strings.Contains(snap.Body.String(), "sha256") {
		t.Fatal("snapshot leaked hashes")
	}
	p, e := readManaged(path, s.domain, s.adminHash)
	if e != nil || p.state.Revision != 4 || len(p.devices) != 1 {
		t.Fatal("saved state inconsistent", e)
	}
	mustManagement(t, req("POST", "/device", `{"revision":4,"action":"revoke","id":"phone"}`), 200)
	if s.allowed(ip) || s.validCredential(rotate.Codes.DoH, true) {
		t.Fatal("revocation failed")
	}
}
func TestManagedWriteGuardsAndConcurrentRevision(t *testing.T) {
	s, token, path := managedFixture(t, true)
	r := httptest.NewRequest("GET", "/api/admin/management", nil)
	r.Header.Set("Origin", "https://foreign.example.org")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.api(w, r)
	if w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	req := func(body string) *httptest.ResponseRecorder { return managedCall(s, token, "POST", "/device", body) }
	if e := os.WriteFile(path+".lock", nil, 0600); e != nil {
		t.Fatal(e)
	}
	mustManagement(t, req(`{"revision":1,"action":"add","id":"one"}`), 409)
	os.Remove(path + ".lock")
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for _, id := range []string{"one", "two"} {
		wg.Add(1)
		go func() { defer wg.Done(); results <- req(`{"revision":1,"action":"add","id":"` + id + `"}`).Code }()
	}
	wg.Wait()
	close(results)
	counts := map[int]int{}
	for code := range results {
		counts[code]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatal(counts)
	}
	p, e := readManaged(path, s.domain, s.adminHash)
	if e != nil || p.state.Revision != 2 || len(p.devices) != 1 {
		t.Fatal("wrong concurrent commit", e)
	}
	// An out-of-band change must not be overwritten, and must not reach runtime.
	p.state.Revision++
	p.state.Audit = append(p.state.Audit, auditEvent{Revision: 3, At: time.Now(), Action: "policy"})
	if e = writeManaged(path, p.state, false); e != nil {
		t.Fatal(e)
	}
	mustManagement(t, req(`{"revision":2,"action":"add","id":"three"}`), 409)
	if len(s.devices) != 1 || s.management.state.Revision != 2 {
		t.Fatal("runtime changed")
	}
	readonly, ro, _ := managedFixture(t, false)
	mustManagement(t, managedCall(readonly, ro, "GET", "", ""), 200)
	mustManagement(t, managedCall(readonly, ro, "POST", "/device", `{"revision":1,"action":"add","id":"no"}`), 403)
	disabled := fixture()
	disabled.adminHash = s.adminHash
	mustManagement(t, managedCall(disabled, token, "GET", "", ""), 404)
}
func TestManagedConfigAndMalformed(t *testing.T) {
	s, token, path := managedFixture(t, true)
	for _, body := range []string{
		`{"revision":1,"action":"add","id":"bad id"}`,
		`{"revision":1,"action":"add","id":"one","extra":true}`,
		`{"revision":1,"action":"add","id":"one"} {}`,
	} {
		mustManagement(t, managedCall(s, token, "POST", "/device", body), 400)
	}
	env := validEnv()
	env["MANAGED_STATE_PATH"] = path
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	if _, e := loadConfig(func(k string) string { return env[k] }); e == nil {
		t.Fatal("mixed modes")
	}
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	delete(env, "ADMIN_SHA256")
	if _, e := loadConfig(func(k string) string { return env[k] }); e == nil {
		t.Fatal("missing admin")
	}
	os.Chmod(path, 0644)
	if _, e := readManaged(path, s.domain, s.adminHash); e == nil {
		t.Fatal("accepted public file")
	}
}

func TestManagedAuditCapAndPersistence(t *testing.T) {
	s, token, path := managedFixture(t, true)
	st := s.management.state
	for i := 2; i <= maxAudit; i++ {
		st.Audit = append(st.Audit, auditEvent{Revision: uint64(i), At: time.Now().UTC(), Action: "policy"})
	}
	st.Revision = maxAudit
	if e := writeManaged(path, st, false); e != nil {
		t.Fatal(e)
	}
	p, e := readManaged(path, s.domain, s.adminHash)
	if e != nil {
		t.Fatal(e)
	}
	s.management.state = p.state
	w := managedCall(s, token, "POST", "/device", `{"revision":200,"action":"add","id":"phone"}`)
	rsp := mustManagement(t, w, 200)
	p, e = readManaged(path, s.domain, s.adminHash)
	if e != nil || len(p.state.Audit) != maxAudit || p.state.Audit[0].Revision != 2 || p.state.Revision != 201 {
		t.Fatal("audit cap failed", e)
	}
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	env["MANAGED_STATE_PATH"] = path
	cfg, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	restarted := makeService(cfg, nil)
	if !restarted.validCredential(rsp.Codes.Activation, false) || !restarted.validCredential(rsp.Codes.DoH, true) {
		t.Fatal("credentials not persistent")
	}
}
func TestManagedOversizedSaveDoesNotChangeRuntime(t *testing.T) {
	s, token, path := managedFixture(t, true)
	// Each individual catalog fits its 256 KiB limit, but the combined JSON exceeds 512 KiB.
	rules := make([]string, 1800)
	direct := make([]string, 1800)
	for i := range rules {
		host := fmt.Sprintf("%04d.%s.%s.example.com", i, strings.Repeat("a", 60), strings.Repeat("b", 60))
		rules[i] = host
		direct[i] = "d" + host
	}
	// The compact request fits the body limit; the indented persisted document does not.
	raw, _ := json.Marshal(managementRequest{Revision: 1, Domains: rules, DirectHosts: direct})
	if len(raw) > maxManagedBytes {
		t.Fatalf("fixture request too large: %d", len(raw))
	}
	w := managedCall(s, token, "PUT", "/policy", string(raw))
	if w.Code != 503 {
		t.Fatalf("expected rejected save, got %d: %s", w.Code, w.Body.String())
	}
	p, e := readManaged(path, s.domain, s.adminHash)
	if e != nil || p.state.Revision != 1 || len(s.domains) != 0 || len(s.directHosts) != 0 {
		t.Fatal("failed save changed state", e)
	}
}
