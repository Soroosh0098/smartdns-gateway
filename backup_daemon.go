package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"syscall"
	"time"
)

var scheduledName = regexp.MustCompile(`^managed-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-r[0-9]+\.sdbackup$`)

func scheduledBackup(key, state, dir, portal string, admin [32]byte, keep int, now time.Time, out io.Writer) error {
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("backup directory must be private")
	}
	if keep < 2 || keep > 90 {
		return errors.New("retention must be 2–90")
	}
	aead, e := recoveryAEAD(key)
	if e != nil {
		return e
	}
	p, e := readManaged(state, portal, admin)
	if e != nil {
		return errors.New("managed snapshot unavailable")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) > 1000 {
		return errors.New("backup directory unreadable or exceeds entry limit")
	}
	// Valid auto-created files only. Never delete an unrelated or invalid archive.
	valid := make([]string, 0, keep+1)
	for _, entry := range entries {
		if !scheduledName.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, e := openRecovery(path, aead, portal, admin); e == nil {
			valid = append(valid, entry.Name())
		}
	}
	sort.Strings(valid)
	// Restarting the daemon must not create needless duplicate backups. The
	// timestamp in our validated filename is only a scheduling hint.
	if len(valid) > 0 {
		name := valid[len(valid)-1]
		at, e := time.Parse("20060102T150405.000000000Z", name[len("managed-"):len("managed-")+26])
		if e == nil && now.Sub(at) >= 0 && now.Sub(at) < time.Hour {
			if last, e := openRecovery(filepath.Join(dir, name), aead, portal, admin); e == nil && last.state.Revision == p.state.Revision {
				fmt.Fprintf(out, "Scheduled backup already verified for revision %d within one hour.\n", p.state.Revision)
				return nil
			}
		}
	}
	raw, e := json.Marshal(p.state)
	if e != nil || len(raw) > maxManagedBytes {
		return errors.New("snapshot too large")
	}
	defer clear(raw)
	name := fmt.Sprintf("managed-%s-r%d.sdbackup", now.UTC().Format("20060102T150405.000000000Z"), p.state.Revision)
	path := filepath.Join(dir, name)
	if e = writeRecoveryFile(path, aead.Seal([]byte(recoveryMagic), nil, raw, recoveryAAD(portal))); e != nil {
		return errors.New("scheduled backup write failed")
	}
	restored, e := openRecovery(path, aead, portal, admin)
	if e != nil || restored.state.Revision != p.state.Revision {
		return errors.New("new encrypted backup verification failed; no pruning")
	}
	valid = append(valid, name)
	sort.Strings(valid)
	for len(valid) > keep {
		oldest := valid[0]
		// Keep the just-written backup even if the host clock moved backwards.
		if oldest == name {
			oldest = valid[1]
			valid = append(valid[:1], valid[2:]...)
		} else {
			valid = valid[1:]
		}
		candidate := filepath.Join(dir, oldest)
		if _, e := openRecovery(candidate, aead, portal, admin); e != nil {
			return errors.New("retention candidate authentication failed; no further pruning")
		}
		if e = os.Remove(candidate); e != nil {
			return errors.New("retention cleanup failed")
		}
	}
	fmt.Fprintf(out, "Scheduled encrypted backup verified: revision %d, retained at most %d authenticated scheduled archives.\n", p.state.Revision, keep)
	return nil
}

func backupDaemon(args []string, get func(string) string, out io.Writer) error {
	if len(args) != 5 {
		return errors.New("usage: backup-daemon KEY STATE DIRECTORY INTERVAL KEEP")
	}
	portal := canonical(get("PUBLIC_HOSTNAME"))
	admin, e := parseDigest(get("ADMIN_SHA256"))
	interval, ie := time.ParseDuration(args[3])
	keep, ke := strconv.Atoi(args[4])
	if !validHostname(portal) || publicSuffix(portal) || e != nil || ie != nil || ke != nil || interval < time.Hour || interval > 7*24*time.Hour || keep < 2 || keep > 90 {
		return errors.New("valid gateway config, interval 1h–168h and retention 2–90 required")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if e := scheduledBackup(args[0], args[1], args[2], portal, admin, keep, time.Now(), out); e != nil {
			// Container fails visibly rather than falsely reporting a verified backup.
			// Operator chooses restart policy; retrying forever could hide failed key/paths.
			return e
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
