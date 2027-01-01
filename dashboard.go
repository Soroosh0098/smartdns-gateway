package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const dashboardMaxJob = 1024 * 1024

var dashboardID = regexp.MustCompile("^[a-f0-9]{32}$")

type dashboardGateway struct {
	Generation      uint64   `json:"generation"`
	Hostname        string   `json:"hostname"`
	Address         string   `json:"address"`
	AddressIPv6     string   `json:"addressIPv6"`
	Aliases         []string `json:"aliases"`
	CertificateMode string   `json:"certificateMode"`
	CertificateID   string   `json:"certificateId,omitempty"`
	LeaseSeconds    int64    `json:"leaseSeconds"`
	CacheSize       int      `json:"cacheSize"`
	CacheTTLSeconds int64    `json:"cacheTtlSeconds"`
	Upstreams       string   `json:"upstreams"`
}
type dashboardJob struct {
	ID          string                   `json:"id"`
	Action      string                   `json:"action"`
	Revision    uint64                   `json:"revision"`
	Gateway     *dashboardGateway        `json:"gateway,omitempty"`
	Certificate string                   `json:"certificate,omitempty"`
	PrivateKey  string                   `json:"privateKey,omitempty"`
	Backup      *dashboardBackupSettings `json:"backup,omitempty"`
	Archive     string                   `json:"archive,omitempty"`
	Upload      string                   `json:"upload,omitempty"`
}
type dashboardResult struct {
	ID      string    `json:"id"`
	Action  string    `json:"action"`
	OK      bool      `json:"ok"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
	Info    any       `json:"info,omitempty"`
}
type dashboardQueueStatus struct {
	Online  bool             `json:"online"`
	Pending bool             `json:"pending"`
	Last    *dashboardResult `json:"last,omitempty"`
}
type dashboardBackupSettings struct {
	Enabled       bool `json:"enabled"`
	IntervalHours int  `json:"intervalHours"`
	Retain        int  `json:"retain"`
}

func dashboardNewID() (string, error) {
	var b [16]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func atomicPrivate(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".dashboard-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	if d, e := os.Open(filepath.Dir(path)); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
func privateJSON(path string, v any, exclusive bool) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > dashboardMaxJob {
		return errors.New("dashboard file exceeds limit")
	}
	if exclusive {
		return writeRecoveryFile(path, b)
	}
	return atomicPrivate(path, b)
}
func readDashboardJSON(path string, v any, max int64) error {
	b, e := readRegularBounded(path, max, true)
	if e != nil {
		return e
	}
	return decodeStrict(strings.NewReader(string(b)), v)
}
func dashboardQueue(dir string) dashboardQueueStatus {
	var q dashboardQueueStatus
	if info, e := os.Stat(filepath.Join(dir, "heartbeat")); e == nil && time.Since(info.ModTime()) < 20*time.Second {
		q.Online = true
	}
	if _, e := os.Lstat(filepath.Join(dir, "pending.json")); e == nil {
		q.Pending = true
	}
	var result dashboardResult
	if readDashboardJSON(filepath.Join(dir, "result.json"), &result, dashboardMaxJob) == nil {
		q.Last = &result
	}
	return q
}
func dashboardHeartbeat(dir string) {
	_ = atomicPrivate(filepath.Join(dir, "heartbeat"), []byte("ready\n"))
}
func processDashboardJob(dir string, fn func(dashboardJob) dashboardResult) {
	path := filepath.Join(dir, "pending.json")
	if _, e := os.Lstat(path); e != nil {
		return
	}
	var job dashboardJob
	if readDashboardJSON(path, &job, dashboardMaxJob) != nil || !dashboardID.MatchString(job.ID) {
		// Quarantine malformed jobs instead of executing or retrying them.
		id, _ := dashboardNewID()
		_ = os.Rename(path, filepath.Join(dir, "rejected-"+id+".json"))
		return
	}
	var previous dashboardResult
	if readDashboardJSON(filepath.Join(dir, "result.json"), &previous, dashboardMaxJob) == nil && previous.ID == job.ID {
		// If result persistence succeeded before a process interruption, only
		// finish the audit and queue acknowledgement, never rerun the action.
		if recordDashboardAudit(dir, dashboardAuditEvent{ID: previous.ID, Action: previous.Action, Revision: job.Revision, At: previous.At, OK: previous.OK}) == nil {
			_ = os.Remove(path)
		}
		return
	}
	result := fn(job)
	result.ID = job.ID
	result.Action = job.Action
	result.At = time.Now().UTC()
	if privateJSON(filepath.Join(dir, "result.json"), result, false) == nil {
		if recordDashboardAudit(dir, dashboardAuditEvent{ID: result.ID, Action: result.Action, Revision: job.Revision, At: result.At, OK: result.OK}) == nil {
			_ = os.Remove(path)
		}
	}
}

func canonicalUpstreams(up []upstreamConfig) string {
	parts := make([]string, 0, len(up))
	for _, u := range up {
		if u.network == "tcp-tls" {
			parts = append(parts, "tls://"+u.address+"#"+u.serverName)
		} else {
			parts = append(parts, "udp://"+u.address)
		}
	}
	return strings.Join(parts, ",")
}
func fromConfig(c config) dashboardGateway {
	mode := "automatic"
	if c.customCertificate {
		mode = "custom"
	}
	return dashboardGateway{Generation: 1, Hostname: c.domain, Address: c.ip.String(), AddressIPv6: validAddrString(c.ip6), Aliases: append([]string{}, c.aliases...), CertificateMode: mode, LeaseSeconds: int64(c.leaseTTL / time.Second), CacheSize: c.cacheSize, CacheTTLSeconds: int64(c.cacheTTL / time.Second), Upstreams: canonicalUpstreams(c.upstreams)}
}
func validAddrString(a netip.Addr) string {
	if a.IsValid() {
		return a.String()
	}
	return ""
}
func normalizeDashboardGateway(v dashboardGateway, anchor string) (dashboardGateway, error) {
	v.Hostname = canonical(strings.TrimSpace(v.Hostname))
	v.Address = strings.TrimSpace(v.Address)
	v.AddressIPv6 = strings.TrimSpace(v.AddressIPv6)
	ip, e := netip.ParseAddr(v.Address)
	if v.Generation == 0 || v.Generation > maxRevision {
		return v, errors.New("invalid configuration generation; refresh before applying")
	}
	if !validHostname(v.Hostname) || publicSuffix(v.Hostname) {
		return v, errors.New("invalid primary gateway hostname")
	}
	if e != nil || !ip.Is4() || !publicIP(ip) {
		return v, errors.New("IPv4 must be an assigned public address without a port or subnet prefix")
	}
	v.Address = ip.String()
	if v.AddressIPv6 != "" {
		ip6, e := netip.ParseAddr(v.AddressIPv6)
		if e != nil || !publicIPv6(ip6) {
			return v, errors.New("IPv6 must be an assigned global address without brackets, port, zone or subnet prefix")
		}
		v.AddressIPv6 = ip6.String()
	}
	if v.Hostname != anchor && !containsHost(v.Aliases, anchor) {
		return v, errors.New("original installation hostname must remain an alias")
	}
	a, e := parseAliases(strings.Join(v.Aliases, ","), v.Hostname)
	if e != nil {
		return v, e
	}
	v.Aliases = append([]string{}, a...)
	if v.CertificateMode != "automatic" && v.CertificateMode != "custom" {
		return v, errors.New("invalid certificate mode")
	}
	if v.CertificateMode == "custom" && !dashboardID.MatchString(v.CertificateID) {
		return v, errors.New("missing validated certificate")
	}
	if v.CertificateMode == "automatic" {
		v.CertificateID = ""
	}
	if v.LeaseSeconds < 60 || v.LeaseSeconds > 86400 || v.CacheSize < 0 || v.CacheSize > 4096 || v.CacheTTLSeconds < 1 || v.CacheTTLSeconds > 3600 {
		return v, errors.New("invalid resolver settings")
	}
	up, e := parseUpstreams(v.Upstreams, ip)
	if e != nil {
		return v, e
	}
	v.Upstreams = canonicalUpstreams(up)
	return v, nil
}
func containsHost(list []string, host string) bool {
	for _, v := range list {
		if canonical(strings.TrimSpace(v)) == host {
			return true
		}
	}
	return false
}
func readGateway(path, anchor string) (dashboardGateway, error) {
	var v dashboardGateway
	if e := readDashboardJSON(path, &v, 16*1024); e != nil {
		return v, e
	}
	return normalizeDashboardGateway(v, anchor)
}
func gatewayEnv(v dashboardGateway, get func(string) string) func(string) string {
	return func(k string) string {
		switch k {
		case "PUBLIC_HOSTNAME":
			return v.Hostname
		case "PUBLIC_IP":
			return v.Address
		case "PUBLIC_IPV6":
			return v.AddressIPv6
		case "PUBLIC_ALIASES":
			return strings.Join(v.Aliases, ",")
		case "CERTIFICATE_MODE":
			return v.CertificateMode
		case "LEASE_TTL":
			return strconv.FormatInt(v.LeaseSeconds, 10) + "s"
		case "CACHE_SIZE":
			return strconv.Itoa(v.CacheSize)
		case "CACHE_MAX_TTL":
			return strconv.FormatInt(v.CacheTTLSeconds, 10) + "s"
		case "UPSTREAMS":
			return v.Upstreams
		default:
			return get(k)
		}
	}
}
func dashboardCaddy(v dashboardGateway) (string, error) {
	ip, e := netip.ParseAddr(v.Address)
	if e != nil {
		return "", e
	}
	ip6, _ := netip.ParseAddr(v.AddressIPv6)
	text, e := renderCaddy(config{ip: ip, ip6: ip6, domain: v.Hostname, aliases: v.Aliases, customCertificate: v.CertificateMode == "custom"})
	if e != nil {
		return "", e
	}
	text = strings.Replace(text, "admin off", "admin unix//dashboard-socket/caddy.sock|0600", 1)
	if v.CertificateMode == "custom" {
		if !dashboardID.MatchString(v.CertificateID) {
			return "", errors.New("invalid staged certificate")
		}
		text = strings.ReplaceAll(text, "/custom-tls/fullchain.pem /custom-tls/key.pem", "/dashboard-gateway/certs/"+v.CertificateID+"/fullchain.pem /dashboard-gateway/certs/"+v.CertificateID+"/key.pem")
	}
	return text, nil
}
func dashboardInit(args []string, get func(string) string, out io.Writer) error {
	if len(args) != 1 && len(args) != 3 {
		return errors.New("usage: dashboard-init NEW_DASHBOARD_DIR [HOST_KEY_DIR HOST_ARCHIVE_DIR]")
	}
	cfg, e := loadConfig(get)
	if e != nil || cfg.management == nil || cfg.customCertificate {
		return errors.New("initialize from a valid managed automatic-certificate configuration")
	}
	root := args[0]
	if e = os.Mkdir(root, 0700); e != nil {
		return errors.New("dashboard directory must be new")
	}
	dirs := []string{"gateway", "gateway/certs", "jobs", "jobs/gateway", "jobs/backup", "socket", "keys", "archives"}
	for _, d := range dirs {
		if e = os.Mkdir(filepath.Join(root, d), 0700); e != nil {
			return e
		}
	}
	v := fromConfig(cfg)
	plan, e := dashboardCaddy(v)
	if e != nil {
		return e
	}
	if e = privateJSON(filepath.Join(root, "gateway", "active.json"), v, true); e != nil {
		return e
	}
	if e = writeRecoveryFile(filepath.Join(root, "gateway", "Caddyfile"), []byte(plan)); e != nil {
		return e
	}
	keyDir, archiveDir := "./dashboard/keys", "./dashboard/archives"
	if len(args) == 3 {
		keyDir, archiveDir = args[1], args[2]
		for _, p := range []string{keyDir, archiveDir} {
			if !filepath.IsAbs(p) || strings.ContainsAny(p, "\r\n\x00:$") {
				return errors.New("backup mounts must be literal absolute host paths")
			}
		}
	} else {
		key := make([]byte, recoveryKeySize)
		if _, e = rand.Read(key); e != nil {
			return e
		}
		if e = writeRecoveryFile(filepath.Join(root, "keys", "managed.recovery-key"), key); e != nil {
			return e
		}
		clear(key)
	}
	// Compose override is fixed and only operator-supplied absolute paths enter
	// quoted mount strings. No Docker socket, shell, or writable host root.
	compose := strings.ReplaceAll(dashboardCompose, "__KEY_DIR__", strconv.Quote(keyDir+":/keys:ro"))
	compose = strings.ReplaceAll(compose, "__ARCHIVE_RW__", strconv.Quote(archiveDir+":/backups"))
	compose = strings.ReplaceAll(compose, "__ARCHIVE_RO__", strconv.Quote(archiveDir+":/dashboard-archives:ro"))
	if e = writeRecoveryFile(filepath.Join(root, "compose.dashboard.yaml"), []byte(compose)); e != nil {
		return e
	}
	fmt.Fprintln(out, "Dashboard control directory initialized. Start with the generated compose override; no service changed.")
	return nil
}

const dashboardCompose = `services:
  resolver:
    environment:
      DASHBOARD_GATEWAY_PATH: /dashboard-gateway/active.json
      DASHBOARD_JOBS_PATH: /dashboard-jobs
      DASHBOARD_ARCHIVES_PATH: /dashboard-archives
    volumes:
      - ./dashboard/gateway:/dashboard-gateway:ro
      - ./dashboard/jobs:/dashboard-jobs
      - __ARCHIVE_RO__
  caddy:
    command: ["caddy", "run", "--config", "/dashboard-gateway/Caddyfile", "--adapter", "caddyfile"]
    volumes:
      - ./dashboard/gateway:/dashboard-gateway:ro
      - ./dashboard/socket:/dashboard-socket
  gateway-controller:
    image: smartdns-gateway:local
    command: ["dashboard-gateway-worker"]
    network_mode: host
    env_file: .env
    environment:
      MANAGED_STATE_PATH: /app/managed/state.json
      MANAGEMENT_WRITE_ENABLED: "true"
      DASHBOARD_GATEWAY_PATH: /dashboard-gateway/active.json
      DASHBOARD_JOBS_PATH: /dashboard-jobs
    volumes:
      - ./managed:/app/managed:ro
      - ./dashboard/gateway:/dashboard-gateway
      - ./dashboard/jobs/gateway:/dashboard-jobs/gateway
      - ./dashboard/socket:/dashboard-socket
      - caddy-data:/certs:ro
      - ${CA_BUNDLE_PATH:-/etc/ssl/certs/ca-certificates.crt}:/etc/ssl/certs/ca-certificates.crt:ro
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
    mem_limit: 96m
    pids_limit: 64
    logging: {driver: json-file, options: {max-size: "2m", max-file: "2"}}
  backup-controller:
    container_name: smartdns-gateway-backups
    image: smartdns-gateway:local
    command: ["dashboard-backup-worker"]
    network_mode: none
    env_file: .env
    environment:
      MANAGED_STATE_PATH: /app/managed/state.json
      DASHBOARD_JOBS_PATH: /dashboard-jobs
      DASHBOARD_BACKUP_GATEWAY_DIR: /dashboard-gateway
    volumes:
      - ./managed:/app/managed:ro
      - ./dashboard/jobs/backup:/dashboard-jobs/backup
      - ./dashboard/gateway:/dashboard-gateway:ro
      - __KEY_DIR__
      - __ARCHIVE_RW__
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
    mem_limit: 96m
    pids_limit: 32
    logging: {driver: json-file, options: {max-size: "2m", max-file: "2"}}
`
