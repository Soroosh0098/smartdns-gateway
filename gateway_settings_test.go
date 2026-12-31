package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGatewayPreviewIsAuthenticatedAndReadOnly(t *testing.T) {
	s, token, path := managedFixture(t, true)
	req := func(method, endpoint, body, code string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/admin/gateway"+endpoint, strings.NewReader(body))
		if code != "" {
			r.Header.Set("Authorization", "Bearer "+code)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if w := req("GET", "", "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := req("POST", "/preview", `{"hostname":"new.example.net","revision":1}`, ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := req("GET", "", "", token); w.Code != 200 || strings.Contains(w.Body.String(), token) {
		t.Fatal(w.Code)
	}
	if w := req("POST", "/preview", `{"hostname":"new.example.net","revision":2}`, token); w.Code != 409 {
		t.Fatal(w.Code)
	}
	for _, host := range []string{"https://example.net", "*.example.net", "com", "127.0.0.1"} {
		w := req("POST", "/preview", `{"hostname":"`+host+`","revision":1}`, token)
		if w.Code != 400 {
			t.Fatalf("%s: %d", host, w.Code)
		}
	}
	w := req("POST", "/preview", `{"hostname":"new.example.net","revision":1}`, token)
	var result struct {
		PolicyCompatible    bool
		Applied             bool
		DNSVerified         bool
		CertificateVerified bool
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || !result.PolicyCompatible || result.Applied || result.DNSVerified || result.CertificateVerified {
		t.Fatalf("bad preview: %d %s", w.Code, w.Body.String())
	}
	after, e := os.ReadFile(path)
	if e != nil || string(before) != string(after) {
		t.Fatal("preview modified state")
	}
	mustManagement(t, managedCall(s, token, "PUT", "/policy", `{"revision":1,"domains":["new.example.net"],"directHosts":[]}`), 200)
	w = req("POST", "/preview", `{"hostname":"new.example.net","revision":2}`, token)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.PolicyCompatible {
		t.Fatalf("policy conflict not detected: %d %s", w.Code, w.Body.String())
	}
}

func TestCertificatePairValidation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsedRoot, e := x509.ParseCertificate(rootDER)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsedRoot)
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"dns.example.net"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, leaf, parsedRoot, &leafKey.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if e = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	writeKey := func(k *ecdsa.PrivateKey) {
		t.Helper()
		raw, e := x509.MarshalECPrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), 0600); e != nil {
			t.Fatal(e)
		}
	}
	writeKey(leafKey)
	cert, e := verifyCertificatePair(certPath, keyPath, "dns.example.net", roots, now)
	if e != nil {
		t.Fatal(e)
	}
	if summary := summarizeCertificate(cert, "dns.example.net", now); summary.State != "expiring" || summary.Issuer != "Test CA" || summary.Expires == nil {
		t.Fatalf("bad metadata: %+v", summary)
	}
	if summarizeCertificate(nil, "dns.example.net", now).State != "unavailable" {
		t.Fatal("nil certificate reported valid")
	}
	for _, tc := range []struct {
		host  string
		roots *x509.CertPool
		at    time.Time
	}{{"else.example.net", roots, now}, {"dns.example.net", x509.NewCertPool(), now}, {"dns.example.net", roots, now.Add(8 * 24 * time.Hour)}} {
		if _, e = verifyCertificatePair(certPath, keyPath, tc.host, tc.roots, tc.at); e == nil {
			t.Fatal("accepted incorrect host, root or expiry")
		}
	}
	writeKey(key)
	if _, e = verifyCertificatePair(certPath, keyPath, "dns.example.net", roots, now); e == nil {
		t.Fatal("accepted mismatched key")
	}
	if summarizeCertificate(&tls.Certificate{}, "dns.example.net", now).State != "unavailable" {
		t.Fatal("malformed certificate reported valid")
	}
}
