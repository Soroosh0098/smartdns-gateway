package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testDevice(ch byte) (string, string, deviceCredential) {
	a := strings.Repeat(string(ch), 64)
	d := strings.Repeat(string(ch+1), 64)
	return a, d, deviceCredential{sha256.Sum256([]byte(a)), sha256.Sum256([]byte(d))}
}
func deviceFixture(entries map[string]deviceCredential) *service {
	return makeService(config{ip: netip.MustParseAddr("9.9.9.9"), domain: domain, leaseTTL: time.Hour, devices: entries}, nil)
}

type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.remote }
func TestDeviceRoamAndRevoke(t *testing.T) {
	a, ad, da := testDevice('a')
	b, _, db := testDevice('c')
	s := deviceFixture(map[string]deviceCredential{"phone": da, "laptop": db})
	ip1 := netip.MustParseAddr("8.8.4.4")
	ip2 := netip.MustParseAddr("8.8.8.8")
	for _, code := range []string{a, b} {
		if ok, grant := s.activateCredential(ip1, code, false); !ok || !grant {
			t.Fatal("activation failed")
		}
	}
	if ok, grant := s.activateCredential(ip2, ad, true); !ok || !grant {
		t.Fatal("DoH roam failed")
	}
	if !s.allowed(ip1) || !s.allowed(ip2) {
		t.Fatal("shared NAT peer or roaming lease lost")
	}
	peer, other := net.Pipe()
	defer other.Close()
	conn := remoteConn{peer, &net.TCPAddr{IP: net.IP(ip1.AsSlice()), Port: 1234}}
	if !s.registerRelay(conn) {
		t.Fatal("could not register relay")
	}
	s.replaceDevices(map[string]deviceCredential{"phone": da})
	if s.allowed(ip1) || !s.allowed(ip2) {
		t.Fatal("revocation affected wrong lease")
	}
	_ = other.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := other.Read(make([]byte, 1)); err == nil {
		t.Fatal("relay still open after revoke")
	}
	if ok, _ := s.activateCredential(ip1, b, false); ok {
		t.Fatal("revoked token accepted")
	}
	s.replaceDevices(map[string]deviceCredential{})
	if s.allowed(ip2) || s.validCredential(ad, true) {
		t.Fatal("revoked DoH still accepted")
	}
}
func TestRotateRevokesAndAtomicReload(t *testing.T) {
	a, _, old := testDevice('a')
	b, _, fresh := testDevice('c')
	ip := netip.MustParseAddr("8.8.8.8")
	s := deviceFixture(map[string]deviceCredential{"phone": old})
	s.activateCredential(ip, a, false)
	s.replaceDevices(map[string]deviceCredential{"phone": fresh})
	if s.allowed(ip) {
		t.Error("rotated credentials retained old lease")
	}
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = s.activateCredential(ip, b, false) }()
		go func() { defer wg.Done(); s.replaceDevices(map[string]deviceCredential{"phone": fresh}) }()
	}
	wg.Wait()
	s.replaceDevices(map[string]deviceCredential{})
	if s.allowed(ip) || s.validCredential(b, false) {
		t.Error("stale grant after revoke")
	}
}
func TestDeviceCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	var out bytes.Buffer
	if e := deviceCommand([]string{"device-add", path, "phone"}, &out); e != nil {
		t.Fatal(e)
	}
	text := out.String()
	parts := strings.Split(text, "\n")
	a := strings.TrimPrefix(parts[1], "Activation code: ")
	d := strings.TrimPrefix(parts[2], "DoH code: ")
	if len(a) != 64 || len(d) != 64 || a == d {
		t.Fatal("invalid generated tokens")
	}
	raw, e := os.ReadFile(path)
	if e != nil || bytes.Contains(raw, []byte(a)) || bytes.Contains(raw, []byte(d)) {
		t.Fatal("plaintext in catalog")
	}
	dev, e := readDevices(path)
	if e != nil || !matchToken(a, dev["phone"].activation) || !matchToken(d, dev["phone"].doh) {
		t.Fatal("digest mismatch")
	}
	if e = deviceCommand([]string{"device-add", path, "phone"}, &out); e == nil {
		t.Error("duplicate device accepted")
	}
	out.Reset()
	if e = deviceCommand([]string{"device-list", path}, &out); e != nil || out.String() != "phone\n" {
		t.Error("unexpected device list")
	}
	if e = deviceCommand([]string{"device-revoke", path, "phone"}, &out); e != nil {
		t.Fatal(e)
	}
	dev, e = readDevices(path)
	if e != nil || len(dev) != 0 {
		t.Error("revocation not saved")
	}
}
func TestDeviceCatalogValidation(t *testing.T) {
	_, _, d := testDevice('a')
	h := hex.EncodeToString(d.activation[:])
	j := hex.EncodeToString(d.doh[:])
	entry := deviceEntry{"phone", h, j}
	file, _ := json.Marshal(deviceFile{[]deviceEntry{entry, entry}})
	if _, e := parseDevices(bytes.NewReader(file)); e == nil {
		t.Error("duplicate ID accepted")
	}
	entry.ID = "bad/path"
	file, _ = json.Marshal(deviceFile{[]deviceEntry{entry}})
	if _, e := parseDevices(bytes.NewReader(file)); e == nil {
		t.Error("invalid ID accepted")
	}
	if _, e := parseDevices(strings.NewReader(`{"devices":[]} trailing`)); e == nil {
		t.Error("trailing data accepted")
	}
	path := filepath.Join(t.TempDir(), "devices.json")
	if e := writeDevices(path, map[string]deviceCredential{}); e != nil {
		t.Fatal(e)
	}
	env := validEnv()
	env["DEVICES_PATH"] = path
	if _, e := loadConfig(func(k string) string { return env[k] }); e == nil {
		t.Error("legacy plus device mode accepted")
	}
	delete(env, "ACTIVATION_SHA256")
	delete(env, "DOH_SHA256")
	cfg, e := loadConfig(func(k string) string { return env[k] })
	if e != nil || cfg.devices == nil {
		t.Error("empty device mode should fail closed, not fallback")
	}
	s := makeService(cfg, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/activate", strings.NewReader(`{"code":"`+strings.Repeat("a", 64)+`"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Client-IP", "8.8.4.4")
	s.api(w, r)
	if w.Code != 403 {
		t.Error("empty device catalog accepted a code")
	}
}
