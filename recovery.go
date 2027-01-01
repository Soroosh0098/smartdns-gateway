package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const recoveryMagic = "SMARTDNS-RECOVERY-1\n"
const recoveryKeySize = 32
const recoveryEnvelopeLimit = maxManagedBytes + 128

// Write an exclusive, private artifact atomically. No existing destination is
// replaced, even if a concurrent operator creates the same destination.
func writeRecoveryFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".smartdns-recovery-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(data); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Link(f.Name(), path); e != nil {
		return e
	}
	if d, e := os.Open(dir); e == nil {
		if d.Sync() != nil {
			appLog.Print("recovery artifact committed; directory sync unavailable")
		}
		_ = d.Close()
	}
	return nil
}

func recoveryAEAD(keyFile string) (cipher.AEAD, error) {
	key, e := readRegularBounded(keyFile, recoveryKeySize, true)
	if e != nil || len(key) != recoveryKeySize {
		return nil, errors.New("recovery key must be a private 32-byte regular file")
	}
	defer clear(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func recoveryAAD(portal string) []byte { return []byte(recoveryMagic + portal) }

func openRecovery(path string, aead cipher.AEAD, portal string, admin [32]byte) (preparedState, error) {
	var empty preparedState
	raw, e := readRegularBounded(path, recoveryEnvelopeLimit, true)
	if e != nil || !bytes.HasPrefix(raw, []byte(recoveryMagic)) {
		return empty, errors.New("invalid or unreadable encrypted backup")
	}
	cleartext, e := aead.Open(nil, nil, raw[len(recoveryMagic):], recoveryAAD(portal))
	if e != nil {
		return empty, errors.New("backup authentication failed (wrong key, hostname or altered backup)")
	}
	defer clear(cleartext)
	if len(cleartext) > maxManagedBytes {
		return empty, errors.New("backup exceeds managed state limit")
	}
	var state managedState
	if decodeStrict(bytes.NewReader(cleartext), &state) != nil {
		return empty, errors.New("backup state invalid")
	}
	return prepareManaged(state, portal, admin)
}

// A recovery candidate restores routing only. If the latest trustworthy state
// is present, preserve all its devices, access restrictions and audit, never the
// historical devices. Whole-host loss starts with zero devices; reissue access
// deliberately. A fresh revision makes all prior roaming journals stale.
func recoveryCandidate(backup preparedState, latest *preparedState, floor uint64, portal string, admin [32]byte, now time.Time) (preparedState, error) {
	if floor < backup.state.Revision || floor >= maxRevision {
		return preparedState{}, errors.New("revision floor invalid")
	}
	state := backup.state
	state.Devices = []deviceEntry{}
	state.Access = nil
	state.Adblock = nil // A lost host may not have the same optional list; enable deliberately.
	state.PolicyHistory = nil
	if latest != nil {
		if floor < latest.state.Revision || latest.state.Revision < backup.state.Revision {
			return preparedState{}, errors.New("latest state and revision floor must not precede backup")
		}
		state = latest.state
		state.setRules(backup.state.ruleSet())
		// Keep the latest audit and device policies. Historical routing snapshots
		// are intentionally cleared so prior rules cannot reappear accidentally.
		state.PolicyHistory = nil
	}
	state.Revision = floor + 1
	state.Audit = append(append([]auditEvent(nil), state.Audit...), auditEvent{Revision: state.Revision, At: now.UTC(), Action: "restore"})
	if len(state.Audit) > maxAudit {
		state.Audit = state.Audit[len(state.Audit)-maxAudit:]
	}
	return prepareManaged(state, portal, admin)
}

func recoveryOps(args []string, get func(string) string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing recovery operation")
	}
	if args[0] == "recovery-keygen" {
		if len(args) != 2 {
			return errors.New("usage: recovery-keygen NEW_PRIVATE_KEY")
		}
		key := make([]byte, recoveryKeySize)
		if _, e := rand.Read(key); e != nil {
			return e
		}
		defer clear(key)
		if e := writeRecoveryFile(args[1], key); e != nil {
			return errors.New("key not created; use a new private destination")
		}
		fmt.Fprintln(out, "Recovery key created. Store separately from encrypted backups; do not print or commit it.")
		return nil
	}
	portal := canonical(get("PUBLIC_HOSTNAME"))
	admin, e := parseDigest(get("ADMIN_SHA256"))
	if !validHostname(portal) || publicSuffix(portal) || e != nil {
		return errors.New("valid PUBLIC_HOSTNAME and ADMIN_SHA256 required")
	}
	op := args[0]
	if (op == "recovery-seal" && len(args) != 4) || (op == "recovery-verify" && len(args) != 3) || (op == "recovery-prepare" && len(args) != 6) {
		return errors.New("usage: recovery-seal KEY STATE NEW_BACKUP | recovery-verify KEY BACKUP | recovery-prepare KEY BACKUP LATEST_STATE_OR_DASH REVISION_FLOOR NEW_STATE")
	}
	if op != "recovery-seal" && op != "recovery-verify" && op != "recovery-prepare" {
		return errors.New("unknown recovery operation")
	}
	aead, e := recoveryAEAD(args[1])
	if e != nil {
		return e
	}
	if op == "recovery-seal" {
		p, e := readManaged(args[2], portal, admin)
		if e != nil {
			return errors.New("invalid managed snapshot")
		}
		raw, e := json.Marshal(p.state)
		if e != nil || len(raw) > maxManagedBytes {
			return errors.New("state exceeds backup bound")
		}
		defer clear(raw)
		envelope := aead.Seal([]byte(recoveryMagic), nil, raw, recoveryAAD(portal))
		if e = writeRecoveryFile(args[3], envelope); e != nil {
			return errors.New("encrypted backup not created; use a new private destination")
		}
		fmt.Fprintf(out, "Encrypted managed snapshot revision %d saved. Full host recovery requires separate configuration and administrator access.\n", p.state.Revision)
		return nil
	}
	p, e := openRecovery(args[2], aead, portal, admin)
	if e != nil {
		return e
	}
	if op == "recovery-verify" {
		fmt.Fprintf(out, "Authenticated managed backup revision %d; %d historical devices, %d routing rules. No state written.\n", p.state.Revision, len(p.devices), p.state.ruleSet().count())
		return nil
	}
	floor, e := strconv.ParseUint(args[4], 10, 64)
	if e != nil {
		return errors.New("invalid revision floor")
	}
	var latest *preparedState
	if args[3] != "-" {
		q, e := readManaged(args[3], portal, admin)
		if e != nil {
			return errors.New("latest state invalid; use '-' only for whole-host recovery with zero devices")
		}
		latest = &q
	}
	candidate, e := recoveryCandidate(p, latest, floor, portal, admin, time.Now())
	if e != nil {
		return e
	}
	if e = writeManaged(args[5], candidate.state, true); e != nil {
		return errors.New("candidate not saved; new private path required")
	}
	fmt.Fprintf(out, "Offline candidate revision %d; %d current devices retained; no historical credentials or roaming checkpoint restored.\n", candidate.state.Revision, len(candidate.devices))
	return nil
}
