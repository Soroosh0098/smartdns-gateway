package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostRecoveryFreshInstallation(t *testing.T) {
	s, admin, state, root := dashboardFixture(t)
	added := mustManagement(t, managedCall(s, admin, "POST", "/device", `{"revision":1,"action":"add","id":"original"}`), 200)
	mustManagement(t, managedCall(s, admin, "PUT", "/policy", `{"revision":2,"domains":[],"directHosts":["example.org"]}`), 200)
	if e := writeRecoveryFile(state+".adblock.txt", []byte("ads.example.org\n")); e != nil {
		t.Fatal(e)
	}
	b := backupController{queue: filepath.Join(root, "jobs", "backup"), state: state, anchor: s.installationHost, admin: s.adminHash, key: filepath.Join(root, "keys", "managed.recovery-key"), dir: filepath.Join(root, "archives"), gatewayDir: filepath.Join(root, "gateway"), settings: dashboardBackupSettings{Enabled: true, IntervalHours: 12, Retain: 9}}
	dashboardHeartbeat(b.queue)
	w := dashboardCall(t, s, admin, "POST", "backup", `{"revision":3,"action":"host-backup"}`)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = dashboardCall(t, s, admin, "POST", "gateway", `{"revision":3,"action":"restart"}`); w.Code != 409 {
		t.Fatal("gateway transition allowed during backup")
	}
	processDashboardJob(b.queue, b.job)
	if q := dashboardQueue(b.queue); q.Last == nil || !q.Last.OK {
		t.Fatal("backup failed", q.Last)
	}
	path := filepath.Join(b.dir, hostRecoveryName)
	raw, e := readRegularBounded(path, hostRecoveryLimit, true)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte(added.Codes.Activation)) || bytes.Contains(raw, []byte("ads.example.org")) {
		t.Fatal("secret or feed escaped authenticated encryption")
	}
	w = dashboardCall(t, s, admin, "GET", "host-download", "")
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), raw) {
		t.Fatal("download mismatch", w.Code)
	}
	if w = dashboardCall(t, s, "wrong", "GET", "host-download", ""); w.Code != 401 {
		t.Fatal("unauthorized host download")
	}
	a, e := b.aead()
	if e != nil {
		t.Fatal(e)
	}
	p, e := openHostSnapshot(raw, a, b.anchor)
	if e != nil || len(p.State.Devices) != 1 || p.Schedule.IntervalHours != 12 {
		t.Fatal("bundle verification failed", e)
	}
	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 1
	if _, e = openHostSnapshot(tampered, a, b.anchor); e == nil {
		t.Fatal("tampering accepted")
	}
	if _, e = openHostSnapshot(raw, a, "different.example.net"); e == nil {
		t.Fatal("wrong installation accepted")
	}
	dest := filepath.Join(t.TempDir(), "fresh")
	get := func(k string) string {
		if k == "PUBLIC_HOSTNAME" {
			return b.anchor
		}
		return ""
	}
	if e = hostRecoveryOps([]string{"host-recovery-prepare", b.key, path, dest, "9.9.9.9", "-"}, get, io.Discard); e != nil {
		t.Fatal(e)
	}
	envraw, e := os.ReadFile(filepath.Join(dest, ".env"))
	if e != nil {
		t.Fatal(e)
	}
	env := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(envraw)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			env[k] = v
		}
	}
	env["MANAGED_STATE_PATH"] = filepath.Join(dest, "managed", "state.json")
	env["DASHBOARD_GATEWAY_PATH"] = filepath.Join(dest, "dashboard", "gateway", "active.json")
	env["DASHBOARD_JOBS_PATH"] = filepath.Join(dest, "dashboard", "jobs")
	env["MANAGEMENT_WRITE_ENABLED"] = "true"
	c, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	next := makeService(c, nil)
	if len(next.devices) != 0 || next.validCredential(added.Codes.Activation, false) || next.adminHash == s.adminHash {
		t.Fatal("historical access restored")
	}
	if c.management.state.Revision != 4 || len(c.management.state.DirectHosts) != 1 || c.ip.String() != "9.9.9.9" {
		t.Fatal("configuration not restored")
	}
	var schedule dashboardBackupSettings
	if e = readDashboardJSON(filepath.Join(dest, "dashboard", "jobs", "backup", "settings.json"), &schedule, 1024); e != nil || schedule != b.settings {
		t.Fatal("backup schedule not restored")
	}
	list, e := os.ReadFile(env["MANAGED_STATE_PATH"] + ".adblock.txt")
	if e != nil || string(list) != "ads.example.org\n" {
		t.Fatal("filter data not restored")
	}
	if _, e = os.Stat(filepath.Join(dest, ".recovery-prepared")); e != nil {
		t.Fatal("missing prepared marker")
	}
	if e = hostRecoveryOps([]string{"host-recovery-prepare", b.key, path, dest, "9.9.9.9", "-"}, get, io.Discard); e == nil {
		t.Fatal("existing destination overwritten")
	}
	// Corruption of the latest bundle refuses download and explicit verification.
	if e = os.WriteFile(path, tampered, 0600); e != nil {
		t.Fatal(e)
	}
	if w = dashboardCall(t, s, admin, "GET", "host-download", ""); w.Code != 409 {
		t.Fatal("changed bundle downloaded", w.Code)
	}
	if result := b.job(dashboardJob{Action: "host-verify"}); result.OK {
		t.Fatal("corrupt bundle authenticated")
	}
	if !b.job(dashboardJob{Action: "host-backup", Revision: 3}).OK {
		t.Fatal("replacement after corrupted bundle failed")
	}
	// The inventory reports bad managed archives without deleting them.
	bad := filepath.Join(b.dir, "manual-20270101T010000.000000000Z-r1.sdbackup")
	if e = writeRecoveryFile(bad, []byte("bad")); e != nil {
		t.Fatal(e)
	}
	inventory, e := b.list()
	if e != nil || inventory.InvalidArchives != 1 || inventory.HostBundle == nil {
		t.Fatal("inventory did not report corrupted archive", e)
	}
	if _, e = os.Stat(bad); e != nil {
		t.Fatal("corrupt archive automatically removed")
	}
	var data map[string]any
	out, _ := json.Marshal(inventory)
	if json.Unmarshal(out, &data) != nil || strings.Contains(string(out), "adminDigest") {
		t.Fatal("inventory exposed private material")
	}
}
