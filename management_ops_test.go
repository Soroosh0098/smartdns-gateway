package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func opsFixture(t *testing.T) (map[string]string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	admin := sha256.Sum256([]byte("synthetic admin"))
	env := map[string]string{"PUBLIC_HOSTNAME": "dns.example.net", "ADMIN_SHA256": hex.EncodeToString(admin[:])}
	domains := filepath.Join(dir, "domains.txt")
	direct := filepath.Join(dir, "direct.txt")
	if e := os.WriteFile(domains, []byte("# fixture\nExample.org\nexample.org\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(direct, []byte("www.example.org\n"), 0600); e != nil {
		t.Fatal(e)
	}
	return env, dir, domains, direct
}
func TestManagementOpsImportBackupRestore(t *testing.T) {
	env, dir, domains, direct := opsFixture(t)
	get := func(k string) string { return env[k] }
	source := filepath.Join(dir, "devices.json")
	a, d, creds := testDevice('a')
	if e := writeDevices(source, map[string]deviceCredential{"phone": creds}); e != nil {
		t.Fatal(e)
	}
	live := filepath.Join(dir, "state.json")
	backup := filepath.Join(dir, "backup.json")
	restored := filepath.Join(dir, "restored.json")
	var out bytes.Buffer
	call := func(args ...string) {
		t.Helper()
		out.Reset()
		if e := managementOps(args, get, &out); e != nil {
			t.Fatal(e)
		}
	}
	call("management-import", source, domains, direct, live)
	if strings.Contains(out.String(), a) || strings.Contains(out.String(), d) {
		t.Fatal("plain code printed")
	}
	initial, e := os.ReadFile(live)
	if e != nil {
		t.Fatal(e)
	}
	admin, _ := parseDigest(env["ADMIN_SHA256"])
	p, e := readManaged(live, env["PUBLIC_HOSTNAME"], admin)
	if e != nil || p.devices["phone"] != creds || p.state.Revision != 1 || len(p.state.Domains) != 1 || !p.direct["www.example.org"] {
		t.Fatal("import mismatch", e)
	}
	call("management-validate", live)
	call("management-backup", live, backup)
	copied, e := os.ReadFile(backup)
	if e != nil || !bytes.Equal(initial, copied) {
		t.Fatal("backup differs", e)
	}
	call("management-restore", backup, restored, "12")
	p, e = readManaged(restored, env["PUBLIC_HOSTNAME"], admin)
	if e != nil || p.state.Revision != 13 || p.devices["phone"] != creds || p.state.Audit[len(p.state.Audit)-1].Action != "restore" {
		t.Fatal("restore mismatch", e)
	}
	// Runtime chooses the same policy and device credentials when starting with restored state.
	runtime := validEnv()
	delete(runtime, "ACTIVATION_SHA256")
	delete(runtime, "DOH_SHA256")
	runtime["ADMIN_SHA256"] = env["ADMIN_SHA256"]
	runtime["MANAGED_STATE_PATH"] = restored
	cfg, e := loadConfig(func(k string) string { return runtime[k] })
	if e != nil {
		t.Fatal(e)
	}
	svc := makeService(cfg, nil)
	if !svc.validCredential(a, false) || !svc.validCredential(d, true) || !svc.selected("api.example.org") || svc.selected("www.example.org") {
		t.Fatal("restored runtime policy mismatch")
	}
	for _, path := range []string{live, backup, restored} {
		info, e := os.Stat(path)
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal("private permissions", e)
		}
	}
	for _, args := range [][]string{
		{"management-import", source, domains, direct, live},
		{"management-backup", live, backup},
		{"management-backup", live, live},
		{"management-restore", backup, restored, "20"},
		{"management-restore", backup, filepath.Join(dir, "bad.json"), "0"},
	} {
		if e := managementOps(args, get, &out); e == nil {
			t.Fatal("unsafe operation accepted", args[0])
		}
	}
	now, e := os.ReadFile(live)
	if e != nil || !bytes.Equal(initial, now) {
		t.Fatal("source overwritten")
	}
}
func TestManagementOpsLegacyAndInvalidInputs(t *testing.T) {
	env, dir, domains, direct := opsFixture(t)
	get := func(k string) string { return env[k] }
	a, _, c := testDevice('a')
	env["ACTIVATION_SHA256"] = hex.EncodeToString(c.activation[:])
	dest := filepath.Join(dir, "legacy.json")
	var out bytes.Buffer
	if e := managementOps([]string{"management-import-legacy", "phone", domains, direct, dest}, get, &out); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(dest)
	if e != nil {
		t.Fatal(e)
	}
	code := strings.TrimSpace(strings.Split(out.String(), "shown once): ")[1])
	if len(code) != 64 || code == a || bytes.Contains(raw, []byte(code)) || strings.Contains(out.String(), a) {
		t.Fatal("invalid one-time code")
	}
	admin, _ := parseDigest(env["ADMIN_SHA256"])
	p, e := readManaged(dest, env["PUBLIC_HOSTNAME"], admin)
	if e != nil || p.devices["phone"].activation != c.activation || p.devices["phone"].doh != sha256.Sum256([]byte(code)) {
		t.Fatal("legacy digest mismatch", e)
	}
	out.Reset()
	if e = managementOps([]string{"management-import-legacy", "phone", domains, direct, dest}, get, &out); e == nil || out.Len() != 0 {
		t.Fatal("code disclosed after failed save")
	}
	bad := filepath.Join(dir, "invalid.json")
	if e = os.WriteFile(domains, []byte("com\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = managementOps([]string{"management-import-legacy", "phone", domains, direct, bad}, get, &out); e == nil {
		t.Fatal("invalid domain accepted")
	}
	if _, e = os.Stat(bad); !os.IsNotExist(e) {
		t.Fatal("failed import made output")
	}
	// Public state, oversized file and symlink cannot be backed up.
	if e = os.Chmod(dest, 0644); e != nil {
		t.Fatal(e)
	}
	if e = managementOps([]string{"management-backup", dest, bad}, get, &out); e == nil {
		t.Fatal("public state accepted")
	}
	if e = os.Chmod(dest, 0600); e != nil {
		t.Fatal(e)
	}
	sym := filepath.Join(dir, "sym.json")
	if e = os.Symlink(dest, sym); e == nil {
		if e = managementOps([]string{"management-backup", sym, bad}, get, &out); e == nil {
			t.Fatal("symlink accepted")
		}
	}
	delete(env, "ADMIN_SHA256")
	if e = managementOps([]string{"management-validate", dest}, get, &out); e == nil {
		t.Fatal("missing admin accepted")
	}
}
