package main

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpstreamAggregateCounters(t *testing.T) {
	s := deviceFixture(nil)
	s.upstreams = []upstreamConfig{{network: "tcp-tls", address: "1.1.1.1:853"}, {network: "tcp-tls", address: "8.8.8.8:853"}}
	s.upstreamAttempt(0)
	s.upstreamResult(0, 100*time.Millisecond, false)
	s.upstreamAttempt(1)
	s.upstreamResult(1, 20*time.Millisecond, true)
	v := s.upstreamSnapshots()
	if len(v) != 2 || v[0].Failures != 1 || v[0].LastFailure == nil || v[1].Successes != 1 || v[1].LastSuccess == nil || v[1].AverageMillis != 20 {
		t.Fatalf("invalid aggregate: %+v", v)
	}
}
func TestScheduledBackupRetainsOnlyAuthenticatedOwnArchives(t *testing.T) {
	s, _, state := managedFixture(t, true)
	_, _, d := testDevice('e')
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	key := filepath.Join(dir, "recovery.key")
	env := func(k string) string {
		if k == "PUBLIC_HOSTNAME" {
			return s.domain
		}
		if k == "ADMIN_SHA256" {
			return hex.EncodeToString(d.activation[:])
		}
		return ""
	}
	if e := recoveryOps([]string{"recovery-keygen", key}, env, io.Discard); e != nil {
		t.Fatal(e)
	}
	unrelated := filepath.Join(dir, "personal.sdbackup")
	if e := os.WriteFile(unrelated, []byte("leave me alone"), 0600); e != nil {
		t.Fatal(e)
	}
	fake := filepath.Join(dir, "managed-20000101T000000.000000000Z-r1.sdbackup")
	if e := os.WriteFile(fake, []byte("not authenticated"), 0600); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Second)
	run := func(at time.Time) {
		t.Helper()
		if e := scheduledBackup(key, state, dir, s.domain, d.activation, 2, at, io.Discard); e != nil {
			t.Fatal(e)
		}
	}
	run(now)
	run(now.Add(2 * time.Minute))
	run(now.Add(24 * time.Hour))
	run(now.Add(48 * time.Hour))
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, f := range entries {
		if scheduledName.MatchString(f.Name()) && !strings.HasPrefix(f.Name(), "managed-2000") {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 authenticated archives, got %d", count)
	}
	for _, f := range []string{unrelated, fake} {
		if _, e = os.Stat(f); e != nil {
			t.Fatal("unrelated/unauthenticated file removed")
		}
	}
}
