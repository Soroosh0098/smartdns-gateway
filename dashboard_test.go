package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dashboardFixture(t *testing.T) (*service, string, string, string) {
	t.Helper()
	s, admin, state := managedFixture(t, true)
	root := filepath.Join(t.TempDir(), "dashboard")
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	env["MANAGED_STATE_PATH"] = state
	env["MANAGEMENT_WRITE_ENABLED"] = "true"
	if e := dashboardInit([]string{root}, func(k string) string { return env[k] }, os.Stdout); e != nil {
		t.Fatal(e)
	}
	env["DASHBOARD_GATEWAY_PATH"] = filepath.Join(root, "gateway", "active.json")
	env["DASHBOARD_JOBS_PATH"] = filepath.Join(root, "jobs")
	env["DASHBOARD_ARCHIVES_PATH"] = filepath.Join(root, "archives")
	cfg, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	return makeService(cfg, nil), admin, state, root
}
func dashboardCall(t *testing.T, s *service, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "/api/admin/dashboard/"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.api(w, r)
	return w
}
func TestDashboardQueueAndConfiguration(t *testing.T) {
	s, admin, state, root := dashboardFixture(t)
	if s.dashboard == nil || s.dashboard.Generation != 1 {
		t.Fatal("dashboard not loaded")
	}
	dir := filepath.Join(root, "jobs", "gateway")
	dashboardHeartbeat(dir)
	if w := dashboardCall(t, s, "bad", "POST", "gateway", `{"revision":1,"action":"restart"}`); w.Code != 401 {
		t.Fatal("unauthorized control accepted")
	}
	w := dashboardCall(t, s, admin, "POST", "gateway", `{"revision":1,"action":"restart"}`)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = dashboardCall(t, s, admin, "POST", "gateway", `{"revision":1,"action":"restart"}`); w.Code != 409 {
		t.Fatal("duplicate job accepted")
	}
	if w = managedCall(s, admin, "POST", "/device", `{"revision":1,"action":"add","id":"other"}`); w.Code != 409 {
		t.Fatal("mutation during gateway transition accepted")
	}
	processDashboardJob(dir, func(j dashboardJob) dashboardResult { return dashboardResult{OK: true, Message: "synthetic applied"} })
	if dashboardQueue(dir).Pending || !dashboardQueue(dir).Last.OK {
		t.Fatal("queue completion not persisted")
	}
	old := *s.dashboard
	next := old
	next.Generation++
	next.CacheSize = 45
	next.LeaseSeconds = 1200
	if e := privateJSON(s.dashboardPath, next, false); e != nil {
		t.Fatal(e)
	}
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	env["MANAGED_STATE_PATH"] = state
	env["MANAGEMENT_WRITE_ENABLED"] = "true"
	env["DASHBOARD_GATEWAY_PATH"] = s.dashboardPath
	env["DASHBOARD_JOBS_PATH"] = s.dashboardJobs
	cfg, e := loadConfig(func(k string) string { return env[k] })
	if e != nil || cfg.cacheSize != 45 || cfg.dashboard.Generation != 2 {
		t.Fatal("persisted settings not applied", e)
	}
	old.Hostname = "other.example.net"
	old.Aliases = nil
	if _, e := normalizeDashboardGateway(old, s.installationHost); e == nil {
		t.Fatal("installation hostname removal allowed")
	}
	text, e := dashboardCaddy(next)
	if e != nil || !strings.Contains(text, "admin unix//dashboard-socket/caddy.sock|0600") || strings.Contains(text, "localhost:2019") {
		t.Fatal("invalid private Caddy control plan")
	}
}
func TestDashboardBackupVerifyRestorePreservesRevocation(t *testing.T) {
	s, admin, state, root := dashboardFixture(t)
	b := backupController{queue: filepath.Join(root, "jobs", "backup"), state: state, anchor: s.installationHost, admin: s.adminHash, key: filepath.Join(root, "keys", "managed.recovery-key"), dir: filepath.Join(root, "archives"), settings: dashboardBackupSettings{Enabled: true, IntervalHours: 24, Retain: 14}}
	dashboardHeartbeat(b.queue)
	add := mustManagement(t, managedCall(s, admin, "POST", "/device", `{"revision":1,"action":"add","id":"old"}`), 200)
	mustManagement(t, managedCall(s, admin, "PUT", "/policy", `{"revision":2,"domains":["site.example.org"],"directHosts":[]}`), 200)
	historical, e := b.sealCurrent("manual")
	if e != nil {
		t.Fatal(e)
	}
	mustManagement(t, managedCall(s, admin, "POST", "/device", `{"revision":3,"action":"revoke","id":"old"}`), 200)
	fresh := mustManagement(t, managedCall(s, admin, "POST", "/device", `{"revision":4,"action":"add","id":"new"}`), 200)
	mustManagement(t, managedCall(s, admin, "PUT", "/policy", `{"revision":5,"domains":["new.example.org"],"directHosts":[]}`), 200)
	w := dashboardCall(t, s, admin, "POST", "backup", fmt.Sprintf(`{"revision":6,"action":"restore-preview","archive":%q}`, historical.Name))
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var job struct {
		ID string `json:"id"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &job); e != nil {
		t.Fatal(e)
	}
	processDashboardJob(b.queue, b.job)
	if q := dashboardQueue(b.queue); q.Last == nil || !q.Last.OK {
		t.Fatal("restore preview failed", q.Last)
	}
	st, e := b.list()
	if e != nil || len(st.Archives) != 2 {
		t.Fatal("missing verified safety backup", e)
	}
	if e = privateJSON(filepath.Join(b.queue, "status.json"), st, false); e != nil {
		t.Fatal(e)
	}
	w = dashboardCall(t, s, admin, "GET", "download?archive="+historical.Name, "")
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), recoveryMagic) {
		t.Fatal("backup download failed")
	}
	w = dashboardCall(t, s, admin, "POST", "restore", fmt.Sprintf(`{"jobId":%q,"revision":6,"confirm":true}`, job.ID))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if s.validCredential(add.Codes.Activation, false) || !s.validCredential(fresh.Codes.Activation, false) || !s.selected("site.example.org") || s.selected("new.example.org") {
		t.Fatal("restore revived credential or failed to restore routing")
	}
	if q := b.job(dashboardJob{Action: "backup-delete", Archive: "../private"}); q.OK {
		t.Fatal("path traversal accepted")
	}
}

func TestDashboardIPv6ValidationExplainsInvalidInput(t *testing.T) {
	s, _, _, _ := dashboardFixture(t)
	v := *s.dashboard
	v.AddressIPv6 = "2606:4700:4700::1111"
	if _, e := normalizeDashboardGateway(v, s.installationHost); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"[2606:4700:4700::1111]", "2606:4700:4700::1111/64", "fe80::1%eth0"} {
		v.AddressIPv6 = bad
		if _, e := normalizeDashboardGateway(v, s.installationHost); e == nil || !strings.Contains(e.Error(), "without brackets") {
			t.Fatal("unclear IPv6 validation", e)
		}
	}
}
