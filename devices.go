package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

const maxDevices = 128
const maxDeviceFile = 64 * 1024

type deviceCredential struct{ activation, doh [32]byte }
type deviceEntry struct {
	ID         string `json:"id"`
	Activation string `json:"activation_sha256"`
	DoH        string `json:"doh_sha256"`
}
type deviceFile struct {
	Devices []deviceEntry `json:"devices"`
}

func validDeviceID(id string) bool {
	if len(id) == 0 || len(id) > 32 {
		return false
	}
	for i, c := range id {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			continue
		}
		if i > 0 && (c == '-' || c == '_') {
			continue
		}
		return false
	}
	return true
}
func parseDigest(value string) ([32]byte, error) {
	var d [32]byte
	b, e := hex.DecodeString(value)
	if e != nil || len(b) != len(d) {
		return d, errors.New("invalid SHA-256 digest")
	}
	copy(d[:], b)
	if d == ([32]byte{}) {
		return d, errors.New("zero SHA-256 digest")
	}
	return d, nil
}
func parseDevices(r io.Reader) (map[string]deviceCredential, error) {
	b, e := io.ReadAll(io.LimitReader(r, maxDeviceFile+1))
	if e != nil || len(b) > maxDeviceFile {
		return nil, errors.New("device catalog unreadable or oversized")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var file deviceFile
	if e = dec.Decode(&file); e != nil || file.Devices == nil || len(file.Devices) > maxDevices {
		return nil, errors.New("invalid device catalog")
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF {
		return nil, errors.New("invalid trailing device catalog data")
	}
	devices := make(map[string]deviceCredential, len(file.Devices))
	seen := make(map[[32]byte]bool)
	for _, entry := range file.Devices {
		if !validDeviceID(entry.ID) {
			return nil, errors.New("invalid device id")
		}
		if _, ok := devices[entry.ID]; ok {
			return nil, errors.New("duplicate device id")
		}
		a, e := parseDigest(entry.Activation)
		if e != nil {
			return nil, e
		}
		d, e := parseDigest(entry.DoH)
		if e != nil {
			return nil, e
		}
		if a == d || seen[a] || seen[d] {
			return nil, errors.New("duplicate credential digest")
		}
		seen[a], seen[d] = true, true
		devices[entry.ID] = deviceCredential{activation: a, doh: d}
	}
	return devices, nil
}
func readDevices(path string) (map[string]deviceCredential, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return parseDevices(f)
}
func writeDevices(path string, devices map[string]deviceCredential) error {
	entries := make([]deviceEntry, 0, len(devices))
	for id, d := range devices {
		entries = append(entries, deviceEntry{id, hex.EncodeToString(d.activation[:]), hex.EncodeToString(d.doh[:])})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	b, e := json.MarshalIndent(deviceFile{entries}, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".smartdns-device-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if _, e = f.Write(append(b, '\n')); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func freshDeviceCode() (string, [32]byte, error) {
	var value [32]byte
	if _, e := rand.Read(value[:]); e != nil {
		return "", [32]byte{}, e
	}
	code := hex.EncodeToString(value[:])
	return code, sha256.Sum256([]byte(code)), nil
}

// deviceCommand is local operator-only. Plaintext codes are printed once after an atomic save.
func deviceCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: device-add|device-revoke <catalog.json> <id>; device-list <catalog.json>")
	}
	op, path := args[0], args[1]
	n := 3
	if op == "device-list" {
		n = 2
	}
	if len(args) != n {
		return errors.New("invalid device command arguments")
	}
	if op != "device-list" {
		lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return errors.New("device catalog locked or not writable")
		}
		_ = lock.Close()
		defer os.Remove(path + ".lock")
	}
	devices, e := readDevices(path)
	if errors.Is(e, os.ErrNotExist) && op == "device-add" {
		devices = map[string]deviceCredential{}
		e = nil
	}
	if e != nil {
		return errors.New("device catalog could not be read")
	}
	if op == "device-list" {
		ids := make([]string, 0, len(devices))
		for id := range devices {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Fprintln(out, id)
		}
		return nil
	}
	id := args[2]
	if !validDeviceID(id) {
		return errors.New("invalid device id")
	}
	switch op {
	case "device-add":
		if _, ok := devices[id]; ok || len(devices) >= maxDevices {
			return errors.New("device already exists or limit reached")
		}
		ac, a, e := freshDeviceCode()
		if e != nil {
			return e
		}
		dc, d, e := freshDeviceCode()
		if e != nil {
			return e
		}
		devices[id] = deviceCredential{a, d}
		if e = writeDevices(path, devices); e != nil {
			return errors.New("could not save device catalog")
		}
		if _, e = fmt.Fprintf(out, "Device: %s\nActivation code: %s\nDoH code: %s\nSave these codes privately; reload the resolver to apply.\n", id, ac, dc); e != nil {
			return errors.New("device saved but code output failed; revoke and create a new device")
		}
	case "device-revoke":
		if _, ok := devices[id]; !ok {
			return errors.New("unknown device")
		}
		delete(devices, id)
		if e = writeDevices(path, devices); e != nil {
			return errors.New("could not save device catalog")
		}
		fmt.Fprintln(out, "Device removed; reload the resolver to apply.")
	default:
		return errors.New("unknown device command")
	}
	return nil
}
