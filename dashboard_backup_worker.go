package main

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

var dashboardArchiveName = regexp.MustCompile(`^(managed|manual|imported)-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-r[0-9]+\.sdbackup$`)

type dashboardArchive struct {
	Name     string    `json:"name"`
	Revision uint64    `json:"revision"`
	At       time.Time `json:"at"`
	Bytes    int64     `json:"bytes"`
	Clients  int       `json:"clients"`
	Rules    int       `json:"rules"`
	SHA256   string    `json:"sha256"`
}
type dashboardBackupStatus struct {
	Available           bool                    `json:"available"`
	Settings            dashboardBackupSettings `json:"settings"`
	Archives            []dashboardArchive      `json:"archives"`
	Error               string                  `json:"error,omitempty"`
	Next                *time.Time              `json:"next,omitempty"`
	HostBundle          *hostArchiveInfo        `json:"hostBundle,omitempty"`
	HostRecoveryEnabled bool                    `json:"hostRecoveryEnabled"`
	InvalidArchives     int                     `json:"invalidArchives"`
}
type dashboardRestorePlan struct {
	JobID          string    `json:"jobId"`
	Archive        string    `json:"archive"`
	SourceRevision uint64    `json:"sourceRevision"`
	TargetRevision uint64    `json:"targetRevision"`
	SafetyArchive  string    `json:"safetyArchive"`
	Rules          policySet `json:"rules"`
}
type backupController struct {
	queue, state, anchor, key, dir string
	gatewayDir                     string
	admin                          [32]byte
	settings                       dashboardBackupSettings
}

func validBackupSettings(p dashboardBackupSettings) bool {
	return p.IntervalHours >= 1 && p.IntervalHours <= 168 && p.Retain >= 2 && p.Retain <= 90
}
func (b backupController) aead() (cipher.AEAD, error) { return recoveryAEAD(b.key) }
func (b backupController) archiveInfo(name string, a cipher.AEAD) (dashboardArchive, error) {
	var info dashboardArchive
	if !dashboardArchiveName.MatchString(name) {
		return info, errors.New("invalid archive identifier")
	}
	path := filepath.Join(b.dir, name)
	p, e := openRecovery(path, a, b.anchor, b.admin)
	if e != nil {
		return info, e
	}
	raw, e := readRegularBounded(path, recoveryEnvelopeLimit, true)
	if e != nil {
		return info, e
	}
	sum := sha256.Sum256(raw)
	st, e := os.Stat(path)
	if e != nil {
		return info, e
	}
	stamp := strings.SplitN(name, "-", 3)[1]
	at, e := time.Parse("20060102T150405.000000000Z", stamp)
	if e != nil {
		return info, e
	}
	return dashboardArchive{Name: name, Revision: p.state.Revision, At: at, Bytes: st.Size(), Clients: len(p.state.Devices), Rules: p.state.ruleSet().count(), SHA256: hex.EncodeToString(sum[:])}, nil
}
func (b backupController) list() (dashboardBackupStatus, error) {
	status := dashboardBackupStatus{Settings: b.settings, Archives: []dashboardArchive{}}
	a, e := b.aead()
	if e != nil {
		status.Error = "Recovery key unavailable."
		return status, e
	}
	dir, e := os.ReadDir(b.dir)
	if e != nil || len(dir) > 1000 {
		status.Error = "Archive directory unavailable or oversized."
		return status, errors.New(status.Error)
	}
	status.Available = true
	status.HostRecoveryEnabled = b.gatewayDir != ""
	var host hostArchiveInfo
	if readDashboardJSON(filepath.Join(b.queue, "host-bundle.json"), &host, 2048) == nil {
		status.HostBundle = &host
	}
	for _, entry := range dir {
		if info, e := b.archiveInfo(entry.Name(), a); e == nil {
			status.Archives = append(status.Archives, info)
		} else if dashboardArchiveName.MatchString(entry.Name()) {
			status.InvalidArchives++
		}
	}
	slices.SortFunc(status.Archives, func(a, b dashboardArchive) int { return b.At.Compare(a.At) })
	return status, nil
}
func (b backupController) sealCurrent(kind string) (dashboardArchive, error) {
	var info dashboardArchive
	if kind != "manual" {
		return info, errors.New("invalid archive kind")
	}
	a, e := b.aead()
	if e != nil {
		return info, e
	}
	p, e := readManaged(b.state, b.anchor, b.admin)
	if e != nil {
		return info, e
	}
	raw, e := json.Marshal(p.state)
	if e != nil || len(raw) > maxManagedBytes {
		return info, errors.New("state invalid")
	}
	defer clear(raw)
	name := fmt.Sprintf("%s-%s-r%d.sdbackup", kind, time.Now().UTC().Format("20060102T150405.000000000Z"), p.state.Revision)
	if e = writeRecoveryFile(filepath.Join(b.dir, name), a.Seal([]byte(recoveryMagic), nil, raw, recoveryAAD(b.anchor))); e != nil {
		return info, e
	}
	return b.archiveInfo(name, a)
}
func (b *backupController) job(job dashboardJob) dashboardResult {
	fail := func(msg string) dashboardResult { return dashboardResult{Message: msg} }
	a, e := b.aead()
	if e != nil {
		return fail("Recovery key unavailable.")
	}
	switch job.Action {
	case "host-backup", "host-verify":
		info, e := b.hostBackup(job, a)
		if e != nil {
			return fail("Host recovery bundle could not be authenticated or written. Existing verified backup remains available where possible.")
		}
		return dashboardResult{OK: true, Message: "Host recovery bundle authenticated. Keep the independent recovery key and encrypted copy off-host.", Info: info}
	case "backup-now":
		info, e := b.sealCurrent("manual")
		if e != nil {
			return fail("Encrypted snapshot creation or verification failed.")
		}
		return dashboardResult{OK: true, Message: "Encrypted backup created and authenticated.", Info: info}
	case "backup-settings":
		if job.Backup == nil || !validBackupSettings(*job.Backup) {
			return fail("Invalid backup schedule or retention.")
		}
		if e = privateJSON(filepath.Join(b.queue, "settings.json"), job.Backup, false); e != nil {
			return fail("Backup settings could not be saved.")
		}
		b.settings = *job.Backup
		return dashboardResult{OK: true, Message: "Backup schedule and retention updated."}
	case "backup-verify":
		info, e := b.archiveInfo(job.Archive, a)
		if e != nil {
			return fail("Archive authentication failed or archive unavailable.")
		}
		return dashboardResult{OK: true, Message: "Archive authenticated successfully.", Info: info}
	case "backup-upload":
		raw, e := base64.StdEncoding.DecodeString(job.Upload)
		if e != nil || len(raw) > recoveryEnvelopeLimit || !strings.HasPrefix(string(raw), recoveryMagic) {
			return fail("Invalid encrypted archive.")
		}
		temp := filepath.Join(b.dir, ".import-"+job.ID)
		if e = writeRecoveryFile(temp, raw); e != nil {
			return fail("Could not stage archive.")
		}
		defer os.Remove(temp)
		p, e := openRecovery(temp, a, b.anchor, b.admin)
		if e != nil {
			return fail("Archive authentication failed. Use an archive encrypted with this installation's recovery key.")
		}
		name := fmt.Sprintf("imported-%s-r%d.sdbackup", time.Now().UTC().Format("20060102T150405.000000000Z"), p.state.Revision)
		if e = writeRecoveryFile(filepath.Join(b.dir, name), raw); e != nil {
			return fail("Could not retain verified archive.")
		}
		info, e := b.archiveInfo(name, a)
		if e != nil {
			return fail("Retained archive verification failed.")
		}
		return dashboardResult{OK: true, Message: "Uploaded encrypted archive authenticated and retained.", Info: info}
	case "backup-delete":
		status, e := b.list()
		if e != nil || len(status.Archives) < 2 {
			return fail("Keep at least one authenticated archive.")
		}
		if _, e = b.archiveInfo(job.Archive, a); e != nil {
			return fail("Archive unavailable or not authenticated.")
		}
		if e = os.Remove(filepath.Join(b.dir, job.Archive)); e != nil {
			return fail("Archive could not be deleted.")
		}
		return dashboardResult{OK: true, Message: "Selected encrypted archive deleted."}
	case "restore-preview":
		if !dashboardArchiveName.MatchString(job.Archive) {
			return fail("Invalid archive identifier.")
		}
		source, e := openRecovery(filepath.Join(b.dir, job.Archive), a, b.anchor, b.admin)
		if e != nil {
			return fail("Archive authentication failed.")
		}
		current, e := readManaged(b.state, b.anchor, b.admin)
		if e != nil || current.state.Revision != job.Revision || source.state.Revision > current.state.Revision {
			return fail("Current state or revision changed. Refresh first.")
		}
		candidate, e := recoveryCandidate(source, &current, current.state.Revision, b.anchor, b.admin, time.Now())
		if e != nil {
			return fail("Routing restore candidate invalid.")
		}
		safety, e := b.sealCurrent("manual")
		if e != nil || safety.Revision != current.state.Revision {
			return fail("Pre-restore safety snapshot could not be verified.")
		}
		plan := dashboardRestorePlan{JobID: job.ID, Archive: job.Archive, SourceRevision: source.state.Revision, TargetRevision: current.state.Revision, SafetyArchive: safety.Name, Rules: candidate.state.ruleSet()}
		if e = privateJSON(filepath.Join(b.queue, "restore.json"), plan, false); e != nil {
			return fail("Restore preview could not be saved.")
		}
		return dashboardResult{OK: true, Message: "Restore preview prepared. No live routing or credentials changed.", Info: map[string]any{"sourceRevision": source.state.Revision, "targetRevision": current.state.Revision, "currentRules": current.state.ruleSet().count(), "restoredRules": candidate.state.ruleSet().count(), "currentClients": len(current.devices), "safetyArchive": safety.Name}}
	}
	return fail("Unsupported backup operation.")
}
func runBackupWorker(get func(string) string) error {
	jobs, state := get("DASHBOARD_JOBS_PATH"), get("MANAGED_STATE_PATH")
	anchor := canonical(get("PUBLIC_HOSTNAME"))
	admin, e := parseDigest(get("ADMIN_SHA256"))
	if jobs == "" || state == "" || e != nil || !validHostname(anchor) {
		return errors.New("backup controller configuration invalid")
	}
	b := backupController{gatewayDir: get("DASHBOARD_BACKUP_GATEWAY_DIR"), queue: filepath.Join(jobs, "backup"), state: state, anchor: anchor, admin: admin, key: "/keys/managed.recovery-key", dir: "/backups", settings: dashboardBackupSettings{Enabled: true, IntervalHours: 24, Retain: 14}}
	var settings dashboardBackupSettings
	if readDashboardJSON(filepath.Join(b.queue, "settings.json"), &settings, 1024) == nil && validBackupSettings(settings) {
		b.settings = settings
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var last, metadata time.Time
	lastError := ""
	for {
		dashboardHeartbeat(b.queue)
		before := b.settings
		pending := dashboardQueue(b.queue).Pending
		processDashboardJob(b.queue, b.job)
		now := time.Now()
		if b.settings != before {
			last = now
		}
		if b.settings.Enabled && (last.IsZero() || now.Sub(last) >= time.Duration(b.settings.IntervalHours)*time.Hour) {
			if e := scheduledBackup(b.key, b.state, b.dir, b.anchor, b.admin, b.settings.Retain, now, os.Stdout); e != nil {
				lastError = "Scheduled backup failed verification."
				last = now.Add(-time.Duration(b.settings.IntervalHours)*time.Hour + 5*time.Minute)
			} else {
				lastError = ""
				last = now
			}
			metadata = time.Time{}
		}
		if pending || metadata.IsZero() || now.Sub(metadata) > 30*time.Second {
			status, _ := b.list()
			if lastError != "" {
				status.Error = lastError
			}
			if b.settings.Enabled && !last.IsZero() {
				next := last.Add(time.Duration(b.settings.IntervalHours) * time.Hour)
				status.Next = &next
			}
			_ = privateJSON(filepath.Join(b.queue, "status.json"), status, false)
			metadata = now
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
