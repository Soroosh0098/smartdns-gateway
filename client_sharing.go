package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

// The admin digest is independent of the managed state file. Derive a
// purpose-specific encryption key, and bind the ciphertext to the client ID.
// Existing hash-only clients remain valid but cannot be revealed.
func clientAEAD(admin [32]byte) (cipher.AEAD, error) {
	if admin == ([32]byte{}) {
		return nil, errors.New("missing management key")
	}
	h := hmac.New(sha256.New, admin[:])
	h.Write([]byte("smartdns-client-sharing-v1"))
	key := h.Sum(nil)
	defer clear(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func sealClientCodes(admin [32]byte, id string, c generatedCodes) (string, error) {
	a, e := clientAEAD(admin)
	if e != nil {
		return "", e
	}
	return base64.RawStdEncoding.EncodeToString(a.Seal(nil, nil, []byte(c.Activation+c.DoH), []byte(id))), nil
}
func openClientCodes(admin [32]byte, id, sealed string, d deviceCredential) (generatedCodes, bool) {
	var c generatedCodes
	a, e := clientAEAD(admin)
	if e != nil {
		return c, false
	}
	b, e := base64.RawStdEncoding.DecodeString(sealed)
	if e != nil {
		return c, false
	}
	plain, e := a.Open(nil, nil, b, []byte(id))
	if e != nil {
		return c, false
	}
	defer clear(plain)
	if len(plain) != 128 {
		return c, false
	}
	c = generatedCodes{string(plain[:64]), string(plain[64:])}
	if !matchToken(c.Activation, d.activation) || !matchToken(c.DoH, d.doh) {
		return generatedCodes{}, false
	}
	return c, true
}
func clientExpiry(previous int64, a accessEdit, now time.Time, renew bool) (int64, error) {
	if a.DurationDays < 0 || a.DurationDays > 3650 || (a.DurationDays > 0 && a.ExpiresAt != nil) {
		return 0, errors.New("invalid duration")
	}
	expiry := previous
	if a.ExpiresAt != nil {
		expiry = *a.ExpiresAt
	}
	if a.DurationDays > 0 {
		base := now.Unix()
		if renew && previous > base {
			base = previous
		}
		expiry = base + int64(a.DurationDays)*86400
	}
	if expiry < 0 || expiry > maxStaticExpiry || (expiry != 0 && expiry <= now.Unix() && expiry != previous) {
		return 0, errors.New("invalid expiry")
	}
	return expiry, nil
}
func editedAccess(previous deviceAccess, a accessEdit, rev uint64, now time.Time, serverIP string, adding bool) (deviceAccess, error) {
	expiry, e := clientExpiry(previous.ExpiresAt, a, now, false)
	if e != nil {
		return previous, e
	}
	static := strings.TrimSpace(a.StaticIP)
	if static == serverIP || (a.StaticUntil != 0 && a.StaticUntil <= now.Unix() && (static != previous.StaticIP || a.StaticUntil != previous.StaticUntil)) {
		return previous, errors.New("invalid static IP or expiry")
	}
	p := previous
	p.Label = a.Label
	p.Disabled = a.Disabled
	p.LeaseSeconds = a.LeaseSeconds
	p.StaticIP = static
	p.StaticUntil = a.StaticUntil
	p.ExpiresAt = expiry
	if adding || p.Disabled != previous.Disabled || p.LeaseSeconds != previous.LeaseSeconds || p.StaticIP != previous.StaticIP || p.StaticUntil != previous.StaticUntil || p.ExpiresAt != previous.ExpiresAt {
		p.Generation = rev
	}
	return p, nil
}

type clientShare struct {
	Codes  generatedCodes `json:"codes"`
	Link   string         `json:"link"`
	DoHURL string         `json:"dohUrl"`
	QR     [][]bool       `json:"qr,omitempty"`
}

func (s *service) makeClientShare(c generatedCodes, qr bool) (clientShare, error) {
	base := "https://" + s.domain
	result := clientShare{Codes: c, Link: base + "/#client=" + c.Activation, DoHURL: base + "/dns-query/" + c.DoH}
	if qr {
		q, e := qrcode.New(result.Link, qrcode.Medium)
		if e != nil {
			return clientShare{}, e
		}
		result.QR = q.Bitmap()
	}
	return result, nil
}
func (s *service) adminClientShare(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	if r.Method != "POST" || s.management == nil {
		http.NotFound(w, r)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if r.Header.Get("Content-Type") != "application/json" || decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil || !validDeviceID(req.ID) {
		http.Error(w, "invalid request", 400)
		return
	}
	m := s.management
	m.mu.Lock()
	defer m.mu.Unlock()
	pos := slices.IndexFunc(m.state.Access, func(p deviceAccess) bool { return p.ID == req.ID })
	if pos < 0 {
		http.Error(w, "credentials cannot be recovered; rotate explicitly", 404)
		return
	}
	s.mu.Lock()
	d := s.devices[req.ID]
	s.mu.Unlock()
	c, ok := openClientCodes(s.adminHash, req.ID, m.state.Access[pos].SealedCodes, d)
	if !ok {
		http.Error(w, "credentials cannot be recovered; rotate explicitly", 404)
		return
	}
	result, e := s.makeClientShare(c, true)
	if e != nil {
		http.Error(w, "QR unavailable", 503)
		return
	}
	jsonReply(w, 200, result)
}
func (s *service) publicClientShare(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.permitActivation(ip) {
		http.Error(w, "rate limit", 429)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if r.Header.Get("Content-Type") != "application/json" || decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	s.mu.Lock()
	id, ok := s.authenticateLocked(req.Code, false)
	p := s.devicePolicies[id]
	c, recovered := openClientCodes(s.adminHash, id, p.SealedCodes, s.devices[id])
	s.mu.Unlock()
	if !ok || !recovered {
		http.Error(w, "client link unavailable", 403)
		return
	}
	profile, ok := s.clientProfile(ip, req.Code)
	if !ok {
		http.Error(w, "client link unavailable", 403)
		return
	}
	result, e := s.makeClientShare(c, false)
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	jsonReply(w, 200, map[string]any{"profile": profile, "share": result})
}
