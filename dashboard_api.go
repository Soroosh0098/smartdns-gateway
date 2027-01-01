package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"
)

func (s *service) dashboardPending(kind string) bool {
	if s.dashboardJobs == "" {
		return false
	}
	_, e := os.Lstat(filepath.Join(s.dashboardJobs, kind, "pending.json"))
	return e == nil
}
func (s *service) dashboardReady() bool {
	return s.dashboard != nil && s.dashboardJobs != "" && s.management != nil
}
func (s *service) dashboardAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	if !s.dashboardReady() {
		http.Error(w, "dashboard control workers not configured", 503)
		return
	}
	m := s.management
	gatewayDir := filepath.Join(s.dashboardJobs, "gateway")
	backupDir := filepath.Join(s.dashboardJobs, "backup")
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/api/admin/dashboard/audit":
			s.dashboardAuditAPI(w)
		case "/api/admin/dashboard/gateway":
			jsonReply(w, 200, map[string]any{"settings": s.dashboard, "worker": dashboardQueue(gatewayDir)})
		case "/api/admin/dashboard/backup":
			var status dashboardBackupStatus
			_ = readDashboardJSON(filepath.Join(backupDir, "status.json"), &status, dashboardMaxJob)
			jsonReply(w, 200, map[string]any{"backup": status, "worker": dashboardQueue(backupDir)})
		case "/api/admin/dashboard/download":
			s.dashboardDownload(w, r, backupDir)
		case "/api/admin/dashboard/host-download":
			s.dashboardHostDownload(w, backupDir)
		default:
			http.NotFound(w, r)
		}
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON POST required", 405)
		return
	}
	if !m.writes {
		http.Error(w, "management writes disabled", 403)
		return
	}
	if r.URL.Path == "/api/admin/dashboard/cache" {
		var req struct {
			Confirm bool `json:"confirm"`
		}
		if decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil || !req.Confirm {
			http.Error(w, "confirmation required", 400)
			return
		}
		n := 0
		if s.cache != nil {
			s.cache.mu.Lock()
			n = len(s.cache.entries)
			clear(s.cache.entries)
			s.cache.order.Init()
			s.cache.cost = 0
			s.cache.mu.Unlock()
		}
		m.mu.Lock()
		audited := s.runtimeAudit("cache-clear", m.state.Revision)
		m.mu.Unlock()
		jsonReply(w, 200, map[string]any{"cleared": n, "auditRecorded": audited})
		return
	}
	if r.URL.Path == "/api/admin/dashboard/adblock-refresh" {
		s.dashboardRefreshAdblock(w, r)
		return
	}
	if r.URL.Path == "/api/admin/dashboard/restore" {
		s.dashboardRestore(w, r, backupDir)
		return
	}
	var job dashboardJob
	if decodeStrict(http.MaxBytesReader(w, r.Body, dashboardMaxJob), &job) != nil || job.ID != "" {
		http.Error(w, "invalid dashboard request", 400)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if job.Revision != m.state.Revision {
		http.Error(w, "revision conflict; refresh", 409)
		return
	}
	var dir string
	switch r.URL.Path {
	case "/api/admin/dashboard/gateway":
		dir = gatewayDir
		if s.dashboardPending("backup") {
			http.Error(w, "backup operation pending", 409)
			return
		}
		if job.Action != "apply-gateway" && job.Action != "restart" {
			http.Error(w, "invalid gateway job", 400)
			return
		}
		if job.Backup != nil || job.Archive != "" || job.Upload != "" || (job.Action == "apply-gateway") != (job.Gateway != nil) || len(job.Certificate) > 128*1024 || len(job.PrivateKey) > 64*1024 || job.Action == "restart" && (job.Certificate != "" || job.PrivateKey != "") {
			http.Error(w, "invalid gateway job", 400)
			return
		}
	case "/api/admin/dashboard/backup":
		dir = backupDir
		if s.dashboardPending("gateway") {
			http.Error(w, "gateway operation pending", 409)
			return
		}
		switch job.Action {
		case "backup-now", "backup-settings", "backup-verify", "backup-upload", "backup-delete", "restore-preview", "host-backup", "host-verify":
		default:
			http.Error(w, "invalid backup job", 400)
			return
		}
		if job.Gateway != nil || job.Certificate != "" || job.PrivateKey != "" || (job.Action == "backup-settings") != (job.Backup != nil) || ((job.Action == "backup-upload") != (job.Upload != "")) {
			http.Error(w, "invalid backup job", 400)
			return
		}
		if job.Action == "backup-verify" || job.Action == "backup-delete" || job.Action == "restore-preview" {
			if !dashboardArchiveName.MatchString(job.Archive) {
				http.Error(w, "invalid archive", 400)
				return
			}
		} else if job.Archive != "" {
			http.Error(w, "unexpected archive", 400)
			return
		}
		if job.Backup != nil && !validBackupSettings(*job.Backup) {
			http.Error(w, "invalid backup schedule", 400)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	status := dashboardQueue(dir)
	if !status.Online {
		http.Error(w, "control worker offline", 503)
		return
	}
	if status.Pending {
		http.Error(w, "operation already pending", 409)
		return
	}
	id, e := dashboardNewID()
	if e != nil {
		http.Error(w, "job generation failed", 503)
		return
	}
	job.ID = id
	if e = privateJSON(filepath.Join(dir, "pending.json"), job, true); e != nil {
		http.Error(w, "job could not be queued", 409)
		return
	}
	jsonReply(w, 202, map[string]any{"id": id, "queued": true})
}
func (s *service) dashboardDownload(w http.ResponseWriter, r *http.Request, backupDir string) {
	name := r.URL.Query().Get("archive")
	if !dashboardArchiveName.MatchString(name) || s.dashboardArchives == "" {
		http.NotFound(w, r)
		return
	}
	var status dashboardBackupStatus
	if readDashboardJSON(filepath.Join(backupDir, "status.json"), &status, dashboardMaxJob) != nil {
		http.Error(w, "archive inventory unavailable", 503)
		return
	}
	var expected *dashboardArchive
	for _, a := range status.Archives {
		if a.Name == name {
			expected = &a
			break
		}
	}
	if expected == nil {
		http.NotFound(w, r)
		return
	}
	raw, e := readRegularBounded(filepath.Join(s.dashboardArchives, name), recoveryEnvelopeLimit, true)
	hash := sha256.Sum256(raw)
	if e != nil || hex.EncodeToString(hash[:]) != expected.SHA256 {
		http.Error(w, "archive changed or unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
	_, _ = w.Write(raw)
}
func (s *service) dashboardRestore(w http.ResponseWriter, r *http.Request, backupDir string) {
	var req struct {
		JobID    string `json:"jobId"`
		Revision uint64 `json:"revision"`
		Confirm  bool   `json:"confirm"`
	}
	if decodeStrict(http.MaxBytesReader(w, r.Body, 2048), &req) != nil || !req.Confirm || !dashboardID.MatchString(req.JobID) {
		http.Error(w, "restore confirmation required", 400)
		return
	}
	m := s.management
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.dashboardPending("gateway") || s.dashboardPending("backup") {
		http.Error(w, "control operation pending", 409)
		return
	}
	var plan dashboardRestorePlan
	var result dashboardResult
	if readDashboardJSON(filepath.Join(backupDir, "restore.json"), &plan, dashboardMaxJob) != nil || readDashboardJSON(filepath.Join(backupDir, "result.json"), &result, dashboardMaxJob) != nil || !result.OK || result.Action != "restore-preview" || result.ID != req.JobID || plan.JobID != req.JobID || plan.TargetRevision != req.Revision || req.Revision != m.state.Revision || !dashboardArchiveName.MatchString(plan.SafetyArchive) || time.Since(result.At) > 15*time.Minute {
		http.Error(w, "restore preview stale; authenticate again", 409)
		return
	}
	// The separate recovery worker verified the current safety snapshot. Check
	// it still exists and matches the current authenticated inventory.
	var status dashboardBackupStatus
	if readDashboardJSON(filepath.Join(backupDir, "status.json"), &status, dashboardMaxJob) != nil {
		http.Error(w, "backup inventory unavailable", 409)
		return
	}
	found := false
	for _, a := range status.Archives {
		if a.Name == plan.SafetyArchive && a.Revision == req.Revision {
			raw, e := readRegularBounded(filepath.Join(s.dashboardArchives, a.Name), recoveryEnvelopeLimit, true)
			sum := sha256.Sum256(raw)
			found = e == nil && hex.EncodeToString(sum[:]) == a.SHA256
		}
	}
	if !found {
		http.Error(w, "safety snapshot missing", 409)
		return
	}
	if m.state.Revision >= maxRevision {
		http.Error(w, "revision limit", 409)
		return
	}
	next := m.state
	next.setRules(plan.Rules)
	next.PolicyHistory = nil
	next.Revision++
	next.Audit = append(slices.Clone(next.Audit), auditEvent{Revision: next.Revision, At: time.Now().UTC(), Action: "restore"})
	if len(next.Audit) > maxAudit {
		next.Audit = next.Audit[len(next.Audit)-maxAudit:]
	}
	prepared, e := prepareManaged(next, s.domain, s.adminHash)
	if e != nil || validateAliasPolicy(s.aliases, prepared.state.ruleSet(), prepared.state.PolicyHistory, prepared.state.Revision) != nil {
		http.Error(w, "restore conflicts with active gateway", 400)
		return
	}
	lock, e := os.OpenFile(m.path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		http.Error(w, "state locked", 409)
		return
	}
	_ = lock.Close()
	defer os.Remove(m.path + ".lock")
	current, e := readManaged(m.path, s.domain, s.adminHash)
	if e != nil || !reflect.DeepEqual(current.state, m.state) {
		http.Error(w, "state changed; refresh", 409)
		return
	}
	if writeManaged(m.path, prepared.state, false) != nil {
		http.Error(w, "restore save failed", 503)
		return
	}
	s.domainMu.Lock()
	s.mu.Lock()
	s.installRuleIndexLocked(prepared.state.ruleSet())
	s.replaceAccessLocked(prepared.devices, prepared.policies, prepared.state.Revision)
	m.state = prepared.state
	s.mu.Unlock()
	s.domainMu.Unlock()
	audited := s.runtimeAudit("routing-restore", m.state.Revision)
	jsonReply(w, 200, map[string]any{"revision": m.state.Revision, "clientsRetained": len(m.state.Devices), "rules": m.state.ruleSet().count(), "auditRecorded": audited})
}
func (s *service) dashboardRefreshAdblock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if decodeStrict(http.MaxBytesReader(w, r.Body, 1024), &req) != nil || !req.Confirm {
		http.Error(w, "confirmation required", 400)
		return
	}
	if !s.adblockRefreshing.CompareAndSwap(false, true) {
		http.Error(w, "ad-block refresh already pending", 409)
		return
	}
	defer s.adblockRefreshing.Store(false)
	// Fixed official data URL only. No user-provided URL, proxy, redirects to
	// alternate hosts, or executing downloaded content.
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Scheme != "https" || req.URL.Hostname() != "cdn.jsdelivr.net" {
			return errors.New("redirect refused")
		}
		return nil
	}}
	defer client.CloseIdleConnections()
	if !s.policyPreviews.permit(clientIP(r), time.Now(), time.Minute, 60, 2) {
		http.Error(w, "rate limit", 429)
		return
	}
	request, e := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt", nil)
	if e != nil {
		http.Error(w, "download initialization failed", 503)
		return
	}
	response, e := client.Do(request)
	if e != nil {
		http.Error(w, "official source unavailable; existing list retained", 503)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		http.Error(w, "official source unavailable", 503)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, maxAdblockBytes+1))
	if e != nil {
		http.Error(w, "download failed", 503)
		return
	}
	cat, e := parseAdblock(raw)
	if e != nil {
		http.Error(w, "download invalid; existing list retained", 400)
		return
	}
	m := s.management
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.dashboardPending("gateway") {
		http.Error(w, "gateway operation pending", 409)
		return
	}
	if atomicPrivate(m.path+".adblock.txt", raw) != nil {
		http.Error(w, "list save failed", 503)
		return
	}
	s.adblock.Store(mountAdblock(cat, m.state.Adblock))
	if !s.runtimeAudit("adblock-refresh", m.state.Revision) {
		appLog.Print("adblock refresh completed; operation audit unavailable")
	}
	jsonReply(w, 200, s.adblockStatus())
}

func (s *service) dashboardHostDownload(w http.ResponseWriter, dir string) {
	var info hostArchiveInfo
	if s.dashboardArchives == "" || readDashboardJSON(filepath.Join(dir, "host-bundle.json"), &info, 2048) != nil {
		http.Error(w, "host bundle unavailable", 404)
		return
	}
	raw, e := readRegularBounded(filepath.Join(s.dashboardArchives, hostRecoveryName), hostRecoveryLimit, true)
	sum := sha256.Sum256(raw)
	if e != nil || len(raw) != info.Bytes || hex.EncodeToString(sum[:]) != info.SHA256 {
		http.Error(w, "host bundle changed or unavailable; verify again", 409)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=smartdns-host.sdhost")
	w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
	_, _ = w.Write(raw)
}
