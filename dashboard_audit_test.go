package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOperationAuditAndSessionRevocation(t *testing.T) {
	s, admin, _, root := dashboardFixture(t)
	dir := filepath.Join(root, "jobs", "gateway")
	dashboardHeartbeat(dir)
	job := dashboardJob{ID: strings.Repeat("a", 32), Action: "restart", Revision: 1}
	if e := privateJSON(filepath.Join(dir, "pending.json"), job, true); e != nil {
		t.Fatal(e)
	}
	calls := 0
	fn := func(dashboardJob) dashboardResult {
		calls++
		return dashboardResult{OK: true, Message: "private detail never copied to audit"}
	}
	processDashboardJob(dir, fn)
	// Reappearing pending request after persisted outcome does not run twice.
	if e := privateJSON(filepath.Join(dir, "pending.json"), job, true); e != nil {
		t.Fatal(e)
	}
	processDashboardJob(dir, fn)
	if calls != 1 {
		t.Fatal("completed operation reran")
	}
	result := dashboardCall(t, s, admin, "GET", "audit", "")
	if result.Code != 200 || strings.Contains(result.Body.String(), "private detail") {
		t.Fatal("invalid audit response")
	}
	var got struct {
		Events   []dashboardAuditEvent `json:"events"`
		Complete bool                  `json:"complete"`
	}
	if e := json.Unmarshal(result.Body.Bytes(), &got); e != nil || len(got.Events) != 1 || !got.Complete || got.Events[0].Action != "restart" {
		t.Fatal(result.Body.String())
	}
	if w := dashboardCall(t, s, "wrong", "GET", "audit", ""); w.Code != 401 {
		t.Fatal("anonymous audit")
	}
	a, ok := s.adminSessions.issue("", time.Now())
	if !ok {
		t.Fatal("session creation")
	}
	b, ok := s.adminSessions.issue("", time.Now())
	if !ok {
		t.Fatal("session creation")
	}
	call := func(origin string, confirm bool) *httptest.ResponseRecorder {
		body := `{"confirm":false}`
		if confirm {
			body = `{"confirm":true}`
		}
		r := httptest.NewRequest("POST", "/api/admin/session/revoke-all", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.AddCookie(adminCookie(a, false))
		w := httptest.NewRecorder()
		s.api(w, r)
		return w
	}
	if w := call("", true); w.Code != 401 {
		t.Fatal("missing Origin accepted")
	}
	if w := call("https://"+s.domain, false); w.Code != 400 {
		t.Fatal("missing confirmation accepted")
	}
	if !s.adminSessions.valid(a, time.Now(), false) || !s.adminSessions.valid(b, time.Now(), false) {
		t.Fatal("sessions cleared early")
	}
	if w := call("https://"+s.domain, true); w.Code != 200 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("revoke-all failed", w.Code)
	}
	if s.adminSessions.valid(a, time.Now(), false) || s.adminSessions.valid(b, time.Now(), false) {
		t.Fatal("old sessions accepted")
	}
	if w := dashboardCall(t, s, admin, "GET", "audit", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "sessions-revoke") {
		t.Fatal("session audit missing; bearer should remain valid")
	}
	// Corrupt audit state is surfaced and not silently overwritten.
	if e := os.WriteFile(filepath.Join(dir, "audit.json"), []byte("invalid"), 0600); e != nil {
		t.Fatal(e)
	}
	if w := dashboardCall(t, s, admin, "GET", "audit", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"complete":false`) {
		t.Fatal("audit corruption hidden")
	}
}
