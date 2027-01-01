package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

// A distinct format and AAD prevents interpreting host bundles as routing
// backups. The independent recovery key is never included.
const hostRecoveryMagic = "SMARTDNS-HOST-1\n"
const hostRecoveryLimit = 12 * 1024 * 1024
const hostRecoveryName = "latest-host.sdhost"

type hostSnapshot struct {
	Schema      int                     `json:"schema"`
	Created     time.Time               `json:"created"`
	Anchor      string                  `json:"anchor"`
	Admin       [32]byte                `json:"adminDigest"`
	Gateway     dashboardGateway        `json:"gateway"`
	State       managedState            `json:"state"`
	Schedule    dashboardBackupSettings `json:"schedule"`
	Adblock     []byte                  `json:"adblock,omitempty"`
	Certificate []byte                  `json:"certificate,omitempty"`
	PrivateKey  []byte                  `json:"privateKey,omitempty"`
}
type hostArchiveInfo struct {
	At         time.Time `json:"at"`
	Revision   uint64    `json:"revision"`
	Generation uint64    `json:"generation"`
	Bytes      int       `json:"bytes"`
	SHA256     string    `json:"sha256"`
}

func validateHostSnapshot(p hostSnapshot, anchor string) error {
	if p.Schema != 1 || p.Anchor != anchor || !validHostname(anchor) || p.Created.IsZero() || p.Admin == ([32]byte{}) || !validBackupSettings(p.Schedule) {
		return errors.New("invalid host recovery metadata")
	}
	v, e := normalizeDashboardGateway(p.Gateway, anchor)
	if e != nil || !reflect.DeepEqual(v, p.Gateway) {
		return errors.New("invalid gateway snapshot")
	}
	prepared, e := prepareManaged(p.State, v.Hostname, p.Admin)
	if e != nil || validateAliasPolicy(v.Aliases, prepared.state.ruleSet(), prepared.state.PolicyHistory, prepared.state.Revision) != nil {
		return errors.New("invalid managed snapshot")
	}
	if len(p.Adblock) > 0 {
		if _, e = parseAdblock(p.Adblock); e != nil {
			return errors.New("invalid adblock snapshot")
		}
	} else if p.State.Adblock != nil && p.State.Adblock.Enabled {
		return errors.New("enabled adblock list missing")
	}
	if v.CertificateMode == "custom" {
		if len(p.Certificate) == 0 || len(p.Certificate) > 128*1024 || len(p.PrivateKey) == 0 || len(p.PrivateKey) > 64*1024 {
			return errors.New("invalid certificate snapshot")
		}
		pair, e := tls.X509KeyPair(p.Certificate, p.PrivateKey)
		if e != nil || len(pair.Certificate) == 0 {
			return errors.New("invalid certificate pair")
		}
		leaf, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			return errors.New("invalid certificate")
		}
		for _, host := range append([]string{v.Hostname}, v.Aliases...) {
			if leaf.VerifyHostname(host) != nil {
				return errors.New("certificate hostname mismatch")
			}
		}
	} else if len(p.Certificate) > 0 || len(p.PrivateKey) > 0 {
		return errors.New("unexpected certificate")
	}
	return nil
}
func collectHostSnapshot(state, gatewayDir, anchor string, admin [32]byte, schedule dashboardBackupSettings, revision uint64) (hostSnapshot, error) {
	var p hostSnapshot
	path := filepath.Join(gatewayDir, "active.json")
	if _, e := os.Lstat(filepath.Join(gatewayDir, "transaction.json")); !os.IsNotExist(e) {
		return p, errors.New("gateway transition pending")
	}
	v, e := readGateway(path, anchor)
	if e != nil {
		return p, e
	}
	m, e := readManaged(state, v.Hostname, admin)
	if e != nil || revision != 0 && m.state.Revision != revision {
		return p, errors.New("state revision invalid or changed")
	}
	p = hostSnapshot{Schema: 1, Created: time.Now().UTC(), Anchor: anchor, Admin: admin, Gateway: v, State: m.state, Schedule: schedule}
	if _, e = os.Lstat(state + ".adblock.txt"); !os.IsNotExist(e) {
		p.Adblock, e = readRegularBounded(state+".adblock.txt", maxAdblockBytes, true)
		if e != nil {
			return p, e
		}
	}
	if v.CertificateMode == "custom" {
		dir := filepath.Join(gatewayDir, "certs", v.CertificateID)
		p.Certificate, e = readRegularBounded(filepath.Join(dir, "fullchain.pem"), 128*1024, true)
		if e != nil {
			return p, e
		}
		p.PrivateKey, e = readRegularBounded(filepath.Join(dir, "key.pem"), 64*1024, true)
		if e != nil {
			return p, e
		}
	}
	if e = validateHostSnapshot(p, anchor); e != nil {
		return p, e
	}
	check, e := readGateway(path, anchor)
	latest, me := readManaged(state, v.Hostname, admin)
	if e != nil || me != nil || !reflect.DeepEqual(check, v) || !reflect.DeepEqual(latest.state, m.state) {
		return p, errors.New("configuration changed during backup; retry")
	}
	if _, e = os.Lstat(filepath.Join(gatewayDir, "transaction.json")); !os.IsNotExist(e) {
		return p, errors.New("gateway transition pending")
	}
	return p, nil
}
func hostRecoveryAAD(anchor string) []byte { return []byte(hostRecoveryMagic + anchor) }
func sealHostSnapshot(p hostSnapshot, a cipher.AEAD) ([]byte, error) {
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > hostRecoveryLimit-128 {
		return nil, errors.New("host snapshot too large")
	}
	defer clear(raw)
	return a.Seal([]byte(hostRecoveryMagic), nil, raw, hostRecoveryAAD(p.Anchor)), nil
}
func openHostSnapshot(raw []byte, a cipher.AEAD, anchor string) (hostSnapshot, error) {
	var p hostSnapshot
	if len(raw) > hostRecoveryLimit || !bytes.HasPrefix(raw, []byte(hostRecoveryMagic)) {
		return p, errors.New("invalid host bundle")
	}
	plain, e := a.Open(nil, nil, raw[len(hostRecoveryMagic):], hostRecoveryAAD(anchor))
	if e != nil {
		return p, errors.New("host bundle authentication failed")
	}
	defer clear(plain)
	if decodeStrict(bytes.NewReader(plain), &p) != nil {
		return p, errors.New("invalid host bundle data")
	}
	return p, validateHostSnapshot(p, anchor)
}

// Prepare only private configuration for a fresh verified release. No old
// administrator or client is automatically authorized after whole-host loss.
// Automatic certificates are reissued; custom certificates must still pass
// the normal trust, hostname and expiry preflight.
func prepareHostRecovery(p hostSnapshot, keyPath, root, ip, ip6 string, out io.Writer) error {
	if e := validateHostSnapshot(p, p.Anchor); e != nil {
		return e
	}
	v := p.Gateway
	v.Address = ip
	v.AddressIPv6 = ip6
	v.Generation = 1
	v, e := normalizeDashboardGateway(v, p.Anchor)
	if e != nil {
		return e
	}
	code, admin, e := freshDeviceCode()
	if e != nil {
		return e
	}
	restored, e := recoveryCandidate(preparedState{state: p.State}, nil, p.State.Revision, v.Hostname, admin, time.Now())
	if e != nil {
		return e
	}
	restored.state.Adblock = p.State.Adblock
	if e = os.Mkdir(root, 0700); e != nil {
		return errors.New("destination must be a new private directory")
	}
	managed := filepath.Join(root, "managed")
	if e = os.Mkdir(managed, 0700); e != nil {
		return e
	}
	state := filepath.Join(managed, "state.json")
	if e = writeManaged(state, restored.state, true); e != nil {
		return e
	}
	if len(p.Adblock) > 0 {
		if e = writeRecoveryFile(state+".adblock.txt", p.Adblock); e != nil {
			return e
		}
	}
	digest := hex.EncodeToString(admin[:])
	env := map[string]string{"PUBLIC_HOSTNAME": p.Anchor, "PUBLIC_IP": v.Address, "ADMIN_SHA256": digest, "MANAGED_STATE_PATH": state, "MANAGEMENT_WRITE_ENABLED": "true"}
	get := func(k string) string { return env[k] }
	dash := filepath.Join(root, "dashboard")
	if e = dashboardInit([]string{dash}, get, io.Discard); e != nil {
		return e
	}
	dir := filepath.Join(dash, "gateway")
	if v.CertificateMode == "custom" {
		certDir := filepath.Join(dir, "certs", v.CertificateID)
		if e = os.Mkdir(certDir, 0700); e != nil {
			return e
		}
		if e = writeRecoveryFile(filepath.Join(certDir, "fullchain.pem"), p.Certificate); e != nil {
			return e
		}
		if e = writeRecoveryFile(filepath.Join(certDir, "key.pem"), p.PrivateKey); e != nil {
			return e
		}
	}
	if e = privateJSON(filepath.Join(dir, "active.json"), v, false); e != nil {
		return e
	}
	caddy, e := dashboardCaddy(v)
	if e != nil {
		return e
	}
	if e = atomicPrivate(filepath.Join(dir, "Caddyfile"), []byte(caddy)); e != nil {
		return e
	}
	if e = privateJSON(filepath.Join(dash, "jobs", "backup", "settings.json"), p.Schedule, true); e != nil {
		return e
	}
	key, e := readRegularBounded(keyPath, recoveryKeySize, true)
	if e != nil || len(key) != recoveryKeySize {
		return errors.New("recovery key unavailable")
	}
	defer clear(key)
	if e = atomicPrivate(filepath.Join(dash, "keys", "managed.recovery-key"), key); e != nil {
		return e
	}
	env["DASHBOARD_GATEWAY_PATH"] = filepath.Join(dir, "active.json")
	env["DASHBOARD_JOBS_PATH"] = filepath.Join(dash, "jobs")
	if _, e = loadConfig(get); e != nil {
		return errors.New("recovered configuration failed preflight; do not start")
	}
	if e = writeRecoveryFile(filepath.Join(root, ".env"), []byte(fmt.Sprintf("PUBLIC_IP=%s\nPUBLIC_HOSTNAME=%s\nADMIN_SHA256=%s\n", v.Address, p.Anchor, digest))); e != nil {
		return e
	}
	if e = writeRecoveryFile(filepath.Join(root, "credentials.txt"), []byte("Admin code: "+code+"\n")); e != nil {
		return e
	}
	if e = writeRecoveryFile(filepath.Join(root, ".recovery-prepared"), []byte("Verified configuration; zero authorized clients.\n")); e != nil {
		return e
	}
	fmt.Fprintln(out, "Fresh private configuration prepared; no service started. New admin credential, zero historical clients, no restored roaming leases. Configure DNS and review before starting.")
	return nil
}
func hostRecoveryOps(args []string, get func(string) string, out io.Writer) error {
	if len(args) != 3 && len(args) != 6 {
		return errors.New("usage: host-recovery-verify KEY BUNDLE | host-recovery-prepare KEY BUNDLE NEW_DIR NEW_IPV4 IPV6_OR_DASH")
	}
	anchor := canonical(get("PUBLIC_HOSTNAME"))
	if !validHostname(anchor) {
		return errors.New("PUBLIC_HOSTNAME must be original installation hostname")
	}
	a, e := recoveryAEAD(args[1])
	if e != nil {
		return e
	}
	raw, e := readRegularBounded(args[2], hostRecoveryLimit, true)
	if e != nil {
		return e
	}
	p, e := openHostSnapshot(raw, a, anchor)
	if e != nil {
		return e
	}
	switch args[0] {
	case "host-recovery-verify":
		if len(args) != 3 {
			return errors.New("invalid verify arguments")
		}
		fmt.Fprintf(out, "Authenticated host bundle revision %d, gateway generation %d, %d historical clients, %d routing rules. No files written.\n", p.State.Revision, p.Gateway.Generation, len(p.State.Devices), p.State.ruleSet().count())
		return nil
	case "host-recovery-prepare":
		if len(args) != 6 {
			return errors.New("invalid prepare arguments")
		}
		ip6 := args[5]
		if ip6 == "-" {
			ip6 = ""
		}
		return prepareHostRecovery(p, args[1], args[3], args[4], ip6, out)
	}
	return errors.New("unsupported host recovery operation")
}

// The single dedicated latest-host slot is replaced only after a fully
// authenticated new bundle was assembled. Normal managed archives are untouched.
func (b backupController) hostBackup(job dashboardJob, a cipher.AEAD) (hostArchiveInfo, error) {
	var info hostArchiveInfo
	path := filepath.Join(b.dir, hostRecoveryName)
	var raw []byte
	var e error
	if job.Action == "host-backup" {
		if b.gatewayDir == "" {
			return info, errors.New("host snapshot mount not configured")
		}
		p, e := collectHostSnapshot(b.state, b.gatewayDir, b.anchor, b.admin, b.settings, job.Revision)
		if e != nil {
			return info, e
		}
		raw, e = sealHostSnapshot(p, a)
		if e != nil {
			return info, e
		}
	} else {
		raw, e = readRegularBounded(path, hostRecoveryLimit, true)
		if e != nil {
			return info, e
		}
	}
	p, e := openHostSnapshot(raw, a, b.anchor)
	if e != nil {
		return info, e
	}
	if job.Action == "host-backup" {
		if e = atomicPrivate(path, raw); e != nil {
			return info, e
		}
	}
	sum := sha256.Sum256(raw)
	info = hostArchiveInfo{At: p.Created, Revision: p.State.Revision, Generation: p.Gateway.Generation, Bytes: len(raw), SHA256: hex.EncodeToString(sum[:])}
	if e = privateJSON(filepath.Join(b.queue, "host-bundle.json"), info, false); e != nil {
		return info, e
	}
	return info, nil
}
