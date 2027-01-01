package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	qrcode "github.com/skip2/go-qrcode"
)

func TestClientProfileIsDeviceScopedAndReadOnly(t *testing.T) {
	a, _, one := testDevice('a')
	b, doh, two := testDevice('b')
	s := deviceFixture(map[string]deviceCredential{"one": one, "two": two})
	ip := netip.MustParseAddr("8.8.4.4")
	if auth, granted := s.activateCredential(ip, a, false); !auth || !granted {
		t.Fatal("fixture activation")
	}
	post := func(code string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/client/status", strings.NewReader(`{"code":"`+code+`"}`))
		r.Header.Set("X-Client-IP", ip.String())
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	for _, code := range []string{"wrong", doh} {
		if w := post(code); w.Code != 403 {
			t.Fatalf("invalid or DoH credential accepted: %d", w.Code)
		}
	}
	w := post(b)
	var result struct{ Profile clientProfile }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Profile.Device != "two" || result.Profile.Active || result.Profile.LeaseSeconds != 0 {
		t.Fatalf("other device inherited grant: %d %s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte(ip.String())) || bytes.Contains(w.Body.Bytes(), []byte(b)) {
		t.Fatal("profile leaked address or secret")
	}
	if p, ok := s.clientProfile(ip, a); !ok || !p.Active || p.Device != "one" {
		t.Fatal("correct grant missing")
	}
	if p, ok := s.clientProfile(ip, b); !ok || p.Active {
		t.Fatal("inspection activated device")
	}
	s.replaceDevices(map[string]deviceCredential{"one": one})
	if w := post(b); w.Code != 403 {
		t.Fatal("revoked code accepted")
	}
}

func TestPublicQRAndFaviconContainOnlyConfiguredGateway(t *testing.T) {
	s := deviceFixture(nil)
	req := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	w := req("/api/onboarding.png?code=do-not-embed")
	expected, e := qrcode.Encode("https://"+s.domain+"/", qrcode.Medium, 256)
	if e != nil || w.Code != 200 || !bytes.Equal(w.Body.Bytes(), expected) || w.Header().Get("Content-Type") != "image/png" {
		t.Fatal("unexpected QR")
	}
	if img, e := png.Decode(w.Body); e != nil || img.Bounds().Dx() != 256 {
		t.Fatal("invalid QR image")
	}
	w = req("/api/favicon.svg")
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || !strings.Contains(w.Body.String(), "<svg") {
		t.Fatal("favicon missing")
	}
}
