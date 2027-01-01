package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const maxDashboardAudit = 200

type dashboardAuditEvent struct {
	ID       string    `json:"id"`
	Action   string    `json:"action"`
	Revision uint64    `json:"revision"`
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
}

func validDashboardAuditAction(action string) bool {
	switch action {
	case "apply-gateway", "restart", "backup-now", "backup-settings", "backup-verify", "backup-upload", "backup-delete", "restore-preview", "host-backup", "host-verify", "cache-clear", "adblock-refresh", "routing-restore", "sessions-revoke":
		return true
	}
	return false
}
func readDashboardAudit(dir string) ([]dashboardAuditEvent, error) {
	path := filepath.Join(dir, "audit.json")
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return []dashboardAuditEvent{}, nil
	}
	var rows []dashboardAuditEvent
	if e := readDashboardJSON(path, &rows, 128*1024); e != nil || len(rows) > maxDashboardAudit {
		return nil, errors.New("operation audit unavailable")
	}
	seen := map[string]bool{}
	for _, v := range rows {
		if !dashboardID.MatchString(v.ID) || seen[v.ID] || !validDashboardAuditAction(v.Action) || v.Revision > maxRevision || v.At.IsZero() {
			return nil, errors.New("invalid operation audit")
		}
		seen[v.ID] = true
	}
	return rows, nil
}

// Job ID deduplication makes the audit crash-recoverable: a persisted result
// is never executed again simply because the audit write was interrupted.
func recordDashboardAudit(dir string, event dashboardAuditEvent) error {
	if !dashboardID.MatchString(event.ID) || !validDashboardAuditAction(event.Action) {
		return errors.New("invalid operation audit event")
	}
	rows, e := readDashboardAudit(dir)
	if e != nil {
		return e
	}
	for _, r := range rows {
		if r.ID == event.ID {
			return nil
		}
	}
	rows = append(rows, event)
	if len(rows) > maxDashboardAudit {
		rows = rows[len(rows)-maxDashboardAudit:]
	}
	return privateJSON(filepath.Join(dir, "audit.json"), rows, false)
}
func (s *service) runtimeAudit(action string, revision uint64) bool {
	id, e := dashboardNewID()
	if e != nil {
		return false
	}
	return recordDashboardAudit(s.dashboardJobs, dashboardAuditEvent{ID: id, Action: action, Revision: revision, At: time.Now().UTC(), OK: true}) == nil
}
func (s *service) dashboardAuditAPI(w http.ResponseWriter) {
	rows := []dashboardAuditEvent{}
	complete := true
	for _, dir := range []string{s.dashboardJobs, filepath.Join(s.dashboardJobs, "gateway"), filepath.Join(s.dashboardJobs, "backup")} {
		data, e := readDashboardAudit(dir)
		if e != nil {
			complete = false
			continue
		}
		rows = append(rows, data...)
	}
	slices.SortFunc(rows, func(a, b dashboardAuditEvent) int { return b.At.Compare(a.At) })
	// At most three independently bounded feeds; display recent entries only.
	if len(rows) > maxDashboardAudit {
		rows = rows[:maxDashboardAudit]
	}
	jsonReply(w, 200, map[string]any{"events": rows, "complete": complete})
}
