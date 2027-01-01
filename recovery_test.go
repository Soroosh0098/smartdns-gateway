package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptedRecoveryDoesNotResurrectRevokedAccess(t *testing.T) {
	s, token, path := managedFixture(t, true)
	_, _, d := testDevice('e')
	env := map[string]string{"PUBLIC_HOSTNAME": s.domain, "ADMIN_SHA256": hex.EncodeToString(d.activation[:])}
	get := func(k string) string { return env[k] }
	mustManagement(t, managedCall(s, token, "POST", "/device", `{"revision":1,"action":"add","id":"revoked"}`), 200)
	mustManagement(t, managedCall(s, token, "POST", "/device", `{"revision":2,"action":"add","id":"retained"}`), 200)
	mustManagement(t, managedCall(s, token, "PUT", "/policy", `{"revision":3,"domains":["backup.example.net"],"directHosts":[]}`), 200)
	dir := t.TempDir()
	key, archive, wrong, candidate, lost := filepath.Join(dir, "recovery.key"), filepath.Join(dir, "backup.sdbackup"), filepath.Join(dir, "wrong.key"), filepath.Join(dir, "candidate.json"), filepath.Join(dir, "lost.json")
	run := func(args ...string) {
		t.Helper()
		if e := recoveryOps(args, get, io.Discard); e != nil {
			t.Fatal(e)
		}
	}
	reject := func(args ...string) {
		t.Helper()
		if e := recoveryOps(args, get, io.Discard); e == nil {
			t.Fatalf("accepted %s", args[0])
		}
	}
	run("recovery-keygen", key)
	reject("recovery-keygen", key)
	run("recovery-keygen", wrong)
	run("recovery-seal", key, path, archive)
	reject("recovery-seal", key, path, archive)
	run("recovery-verify", key, archive)
	reject("recovery-verify", wrong, archive)
	raw, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte("revoked")) || bytes.Contains(raw, []byte("backup.example.net")) {
		t.Fatal("plaintext in envelope")
	}
	bad := filepath.Join(dir, "altered.sdbackup")
	raw[len(raw)-1] ^= 1
	if e = os.WriteFile(bad, raw, 0600); e != nil {
		t.Fatal(e)
	}
	reject("recovery-verify", key, bad)
	for _, p := range []string{key, archive} {
		info, e := os.Stat(p)
		if e != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatal("not private")
		}
	}
	mustManagement(t, managedCall(s, token, "POST", "/device", `{"revision":4,"action":"revoke","id":"revoked"}`), 200)
	mustManagement(t, managedCall(s, token, "POST", "/device", `{"revision":5,"action":"access","id":"retained","access":{"disabled":true}}`), 200)
	mustManagement(t, managedCall(s, token, "PUT", "/policy", `{"revision":6,"domains":["latest.example.net"],"directHosts":[]}`), 200)
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	reject("recovery-prepare", key, archive, path, "6", candidate)
	run("recovery-prepare", key, archive, path, "7", candidate)
	reject("recovery-prepare", key, archive, path, "7", candidate)
	p, e := readManaged(candidate, s.domain, d.activation)
	if e != nil {
		t.Fatal(e)
	}
	if p.state.Revision != 8 || p.state.Domains[0] != "backup.example.net" || len(p.devices) != 1 || !p.policies["retained"].Disabled {
		t.Fatal("candidate did not preserve current access restrictions and restore routing")
	}
	if _, ok := p.devices["revoked"]; ok {
		t.Fatal("revoked credential returned")
	}
	run("recovery-prepare", key, archive, "-", "7", lost)
	q, e := readManaged(lost, s.domain, d.activation)
	if e != nil || len(q.devices) != 0 || len(q.state.Access) != 0 || q.state.Revision != 8 {
		t.Fatal("whole-host recovery did not fail closed")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(original, after) {
		t.Fatal("live state changed")
	}
	env["PUBLIC_HOSTNAME"] = "wrong.example.net"
	reject("recovery-verify", key, archive)
	env["PUBLIC_HOSTNAME"] = s.domain
	if e = os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	reject("recovery-verify", key, archive)
}

func TestRecoveryInvalidArguments(t *testing.T) {
	env := validEnv()
	_, _, d := testDevice('e')
	env["ADMIN_SHA256"] = hex.EncodeToString(d.activation[:])
	get := func(k string) string { return env[k] }
	for _, args := range [][]string{{}, {"recovery-keygen"}, {"recovery-seal"}, {"recovery-verify", "missing"}, {"recovery-prepare"}, {"unknown"}} {
		if e := recoveryOps(args, get, io.Discard); e == nil {
			t.Fatal("bad arguments accepted")
		}
	}
	var out strings.Builder
	if e := recoveryOps([]string{"recovery-keygen", filepath.Join(t.TempDir(), "key")}, get, &out); e != nil || !strings.Contains(out.String(), "Recovery key created") {
		t.Fatal(e)
	}
}
