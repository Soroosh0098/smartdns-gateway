package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func restartManaged(t *testing.T, s *service, path string) *service {
	t.Helper()
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["MANAGED_STATE_PATH"] = path
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	env["MANAGEMENT_WRITE_ENABLED"] = "true"
	c, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return makeService(c, nil)
}

func accessChange(t *testing.T, s *service, admin, id string, revision uint64, a accessEdit, expected int) {
	t.Helper()
	b, err := json.Marshal(managementRequest{Revision: revision, Action: "access", ID: id, Access: &a})
	if err != nil {
		t.Fatal(err)
	}
	mustManagement(t, managedCall(s, admin, "POST", "/device", string(b)), expected)
}
func addAccessDevice(t *testing.T, s *service, admin, id string, rev uint64) *generatedCodes {
	t.Helper()
	r := mustManagement(t, managedCall(s, admin, "POST", "/device", fmt.Sprintf(`{"revision":%d,"action":"add","id":%q}`, rev, id)), 200)
	if r.Codes == nil {
		t.Fatal("missing codes")
	}
	return r.Codes
}

func TestManagedPersistentRoamingAndStaticAccess(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	codes := addAccessDevice(t, s, admin, "phone", 1)
	ip1 := netip.MustParseAddr("8.8.4.4")
	ip2 := netip.MustParseAddr("8.8.8.8")
	static := netip.MustParseAddr("1.1.1.1")
	if auth, ok := s.activateCredential(ip1, codes.Activation, false); !auth || !ok {
		t.Fatal("first activation failed")
	}
	journal, err := os.ReadFile(path + ".leases.json")
	if err != nil || bytes.Contains(journal, []byte(codes.Activation)) || bytes.Contains(journal, []byte(codes.DoH)) {
		t.Fatal("private checkpoint missing or contains plaintext codes")
	}
	info, err := os.Stat(path + ".leases.json")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("checkpoint not private")
	}
	// Immediate repeated DoH renewal must not rewrite the journal.
	for i := 0; i < 20; i++ {
		if _, ok := s.activateCredential(ip1, codes.DoH, true); !ok {
			t.Fatal("DoH refresh denied")
		}
	}
	again, _ := os.ReadFile(path + ".leases.json")
	if !bytes.Equal(journal, again) {
		t.Fatal("steady-state renewal rewrote checkpoint")
	}
	s = restartManaged(t, s, path)
	if !s.allowed(ip1) {
		t.Fatal("valid dynamic grant did not survive restart")
	}
	if auth, ok := s.activateCredential(ip2, codes.DoH, true); !auth || !ok {
		t.Fatal("roaming move failed")
	}
	if s.allowed(ip1) || !s.allowed(ip2) {
		t.Fatal("old IP retained after move")
	}
	s = restartManaged(t, s, path)
	if s.allowed(ip1) || !s.allowed(ip2) {
		t.Fatal("restart revived old roaming IP")
	}
	p := accessEdit{Label: "Office laptop", LeaseSeconds: 3600, StaticIP: static.String()}
	accessChange(t, s, admin, "phone", 2, p, 200)
	if !s.allowed(static) || s.allowed(ip2) {
		t.Fatal("static configuration did not apply or stale roaming remained")
	}
	if auth, ok := s.activateCredential(static, codes.Activation, false); !auth || !ok {
		t.Fatal("static access activation rejected")
	}
	if _, ok := s.persistedRoaming["phone"]; ok {
		t.Fatal("static IP generated fallback dynamic lease")
	}
	s = restartManaged(t, s, path)
	if !s.allowed(static) {
		t.Fatal("static grant did not survive restart")
	}
	if _, ok := s.activateCredential(ip2, codes.Activation, false); !ok {
		t.Fatal("roaming with separate static grant failed")
	}
	if !s.allowed(static) || !s.allowed(ip2) {
		t.Fatal("roaming displaced static access")
	}
	status := s.adminStatus(time.Now())
	if len(status.Devices) != 1 || !status.Devices[0].Permanent || !status.Devices[0].StaticActive || !status.Devices[0].RoamingActive {
		t.Fatal("incorrect access status")
	}
	peer, other := net.Pipe()
	defer other.Close()
	conn := remoteConn{peer, &net.TCPAddr{IP: net.IP(static.AsSlice()), Port: 1234}}
	if !s.registerRelay(conn) {
		t.Fatal("static relay denied")
	}
	p.Disabled = true
	accessChange(t, s, admin, "phone", 3, p, 200)
	if s.allowed(static) || s.allowed(ip2) || s.validCredential(codes.Activation, false) || s.validCredential(codes.DoH, true) {
		t.Fatal("disabled device retains access")
	}
	_ = other.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := other.Read(make([]byte, 1)); e == nil {
		t.Fatal("disabled static relay stayed open")
	}
	s = restartManaged(t, s, path)
	if s.allowed(static) || s.allowed(ip2) {
		t.Fatal("restart restored disabled grants")
	}
	p.Disabled = false
	accessChange(t, s, admin, "phone", 4, p, 200)
	if !s.allowed(static) || s.allowed(ip2) {
		t.Fatal("reenable revived old roaming grant")
	}
	rotate := mustManagement(t, managedCall(s, admin, "POST", "/device", `{"revision":5,"action":"rotate","id":"phone"}`), 200)
	if s.allowed(static) || s.validCredential(codes.DoH, true) {
		t.Fatal("rotation retained static or old credential")
	}
	if rotate.Codes == nil {
		t.Fatal("rotation missing code")
	}
	s = restartManaged(t, s, path)
	if s.allowed(static) || s.allowed(ip2) {
		t.Fatal("restart restored rotated grants")
	}
	if _, ok := s.activateCredential(ip2, rotate.Codes.Activation, false); !ok {
		t.Fatal("new code denied")
	}
	mustManagement(t, managedCall(s, admin, "POST", "/device", `{"revision":6,"action":"revoke","id":"phone"}`), 200)
	s = restartManaged(t, s, path)
	if s.allowed(ip2) || s.validCredential(rotate.Codes.Activation, false) || len(s.devicePolicies) > 0 {
		t.Fatal("revocation not durable")
	}
}

func TestStaticAccessValidationExpiryAndFailedCheckpoint(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	codes := addAccessDevice(t, s, admin, "one", 1)
	_ = addAccessDevice(t, s, admin, "two", 2)
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "8.8.8.0/24", "::1", "9.9.9.9", " 9.9.9.9 "} {
		accessChange(t, s, admin, "one", 3, accessEdit{StaticIP: ip}, 400)
	}
	for _, a := range []accessEdit{{LeaseSeconds: 1}, {LeaseSeconds: 86401}, {StaticUntil: time.Now().Unix() + 100}, {StaticIP: "1.1.1.1", StaticUntil: time.Now().Unix() - 10}, {Label: "bad\nname"}} {
		accessChange(t, s, admin, "one", 3, a, 400)
	}
	static := netip.MustParseAddr("1.1.1.1")
	accessChange(t, s, admin, "one", 3, accessEdit{StaticIP: static.String(), StaticUntil: time.Now().Unix() + 60}, 200)
	accessChange(t, s, admin, "two", 4, accessEdit{StaticIP: static.String()}, 400)
	if !s.allowed(static) {
		t.Fatal("static grant missing")
	}
	s.mu.Lock()
	l := s.leases[static]
	l.static["one"] = time.Now().Add(-time.Second)
	s.refreshLeaseLocked(static, l, time.Now())
	s.mu.Unlock()
	if s.allowed(static) {
		t.Fatal("expired static access accepted")
	}
	ip1 := netip.MustParseAddr("8.8.4.4")
	ip2 := netip.MustParseAddr("8.8.8.8")
	if _, ok := s.activateCredential(ip1, codes.Activation, false); !ok {
		t.Fatal("initial roaming denied")
	}
	journal := path + ".leases.json"
	// Simulate a private filesystem failure at the checkpoint target.
	if err := os.Rename(journal, journal+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	if auth, ok := s.activateCredential(ip2, codes.Activation, false); !auth || ok {
		t.Fatal("uncommitted roam was accepted")
	}
	if !s.allowed(ip1) || s.allowed(ip2) {
		t.Fatal("failed commit incorrectly moved grant")
	}
	// An invalid nonregular journal never grants access during restart.
	s = restartManaged(t, s, path)
	if s.allowed(ip1) || s.allowed(ip2) {
		t.Fatal("invalid checkpoint revived access")
	}
}

func TestRoamingJournalFailsClosed(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	codes := addAccessDevice(t, s, admin, "phone", 1)
	ip := netip.MustParseAddr("8.8.4.4")
	if _, ok := s.activateCredential(ip, codes.Activation, false); !ok {
		t.Fatal("initial activation failed")
	}
	file := path + ".leases.json"
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var original roamingFile
	if json.Unmarshal(raw, &original) != nil {
		t.Fatal("invalid journal")
	}
	for _, name := range []string{"expired", "future", "wrong revision", "different fingerprint", "duplicate", "unsafe file mode", "malformed"} {
		t.Run(name, func(t *testing.T) {
			var f roamingFile
			_ = json.Unmarshal(raw, &f)
			mode := os.FileMode(0600)
			switch name {
			case "expired":
				f.Grants[0].Until = time.Now().Unix() - 1
			case "future":
				f.Grants[0].Until = time.Now().Add(48 * time.Hour).Unix()
			case "wrong revision":
				f.Revision++
			case "different fingerprint":
				f.Grants[0].Fingerprint = "wrong"
			case "duplicate":
				f.Grants = append(f.Grants, f.Grants[0])
			case "unsafe file mode":
				mode = 0644
			}
			b, _ := json.Marshal(f)
			if name == "malformed" {
				b = []byte("{")
			}
			if err := os.WriteFile(file, b, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(file, mode); err != nil {
				t.Fatal(err)
			}
			restarted := restartManaged(t, s, path)
			if restarted.allowed(ip) {
				t.Fatal("unsafe journal restored grant")
			}
			if err := os.Chmod(file, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRoamingOptOutRequiresDiscardingCheckpoint(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	codes := addAccessDevice(t, s, admin, "phone", 1)
	if _, ok := s.activateCredential(netip.MustParseAddr("8.8.8.8"), codes.Activation, false); !ok {
		t.Fatal("initial lease denied")
	}
	env := validEnv()
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	env["MANAGED_STATE_PATH"] = path
	env["ADMIN_SHA256"] = hex.EncodeToString(s.adminHash[:])
	env["PERSIST_ROAMING_LEASES"] = "false"
	if _, e := loadConfig(func(k string) string { return env[k] }); e == nil {
		t.Fatal("opt-out accepted stale checkpoint")
	}
	if e := os.Rename(path+".leases.json", path+".leases.json.discarded"); e != nil {
		t.Fatal(e)
	}
	c, e := loadConfig(func(k string) string { return env[k] })
	if e != nil {
		t.Fatal(e)
	}
	f := makeService(c, nil)
	if f.roamingPath != "" || f.allowed(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("opt-out restored a grant")
	}
}

func TestDeviceLabelDoesNotInterruptRoaming(t *testing.T) {
	s, admin, path := managedFixture(t, true)
	codes := addAccessDevice(t, s, admin, "phone", 1)
	ip := netip.MustParseAddr("8.8.8.8")
	if _, ok := s.activateCredential(ip, codes.Activation, false); !ok {
		t.Fatal("activation failed")
	}
	accessChange(t, s, admin, "phone", 2, accessEdit{Label: "Office"}, 200)
	if !s.allowed(ip) {
		t.Fatal("metadata-only edit revoked access")
	}
	s = restartManaged(t, s, path)
	if !s.allowed(ip) || s.devicePolicies["phone"].Label != "Office" {
		t.Fatal("metadata persistence incorrect")
	}
}
