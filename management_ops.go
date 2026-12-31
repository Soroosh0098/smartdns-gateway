package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

// All operations write new, private files exclusively. None changes a running
// resolver or the source file. The same validator as startup is used.
func managementOps(args []string, get func(string) string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing management operation")
	}
	portal := canonical(get("PUBLIC_HOSTNAME"))
	if !validHostname(portal) || publicSuffix(portal) {
		return errors.New("PUBLIC_HOSTNAME must be a DNS hostname")
	}
	admin, e := parseDigest(get("ADMIN_SHA256"))
	if e != nil {
		return errors.New("a distinct ADMIN_SHA256 is required")
	}
	op := args[0]
	switch op {
	case "management-validate":
		if len(args) != 2 {
			return errors.New("usage: management-validate <state.json>")
		}
		p, e := readManaged(args[1], portal, admin)
		if e != nil {
			return errors.New("managed state invalid or unreadable")
		}
		_, e = fmt.Fprintf(out, "Valid state: revision %d, %d devices, %d selected domains, %d direct hosts.\n", p.state.Revision, len(p.devices), len(p.state.Domains), len(p.state.DirectHosts))
		return e
	case "management-backup":
		if len(args) != 3 {
			return errors.New("usage: management-backup <state.json> <new-backup.json>")
		}
		p, e := readManaged(args[1], portal, admin)
		if e != nil {
			return errors.New("managed state invalid or unreadable")
		}
		if e = writeManaged(args[2], p.state, true); e != nil {
			return errors.New("backup not created; destination must be a new writable file")
		}
		_, e = fmt.Fprintf(out, "Private snapshot saved at revision %d.\n", p.state.Revision)
		return e
	case "management-restore":
		if len(args) != 4 {
			return errors.New("usage: management-restore <backup.json> <new-state.json> <last-known-revision>")
		}
		p, e := readManaged(args[1], portal, admin)
		if e != nil {
			return errors.New("backup invalid or unreadable")
		}
		floor, e := strconv.ParseUint(args[3], 10, 64)
		if e != nil || floor < p.state.Revision || floor >= maxRevision {
			return errors.New("last-known revision must be at least the backup revision and below the revision limit")
		}
		st := p.state
		st.Revision = floor + 1
		st.Audit = append(st.Audit, auditEvent{Revision: st.Revision, At: time.Now().UTC(), Action: "restore"})
		if len(st.Audit) > maxAudit {
			st.Audit = st.Audit[len(st.Audit)-maxAudit:]
		}
		prepared, e := prepareManaged(st, portal, admin)
		if e != nil {
			return errors.New("restore candidate invalid")
		}
		if e = writeManaged(args[2], prepared.state, true); e != nil {
			return errors.New("restore candidate not created; use a new writable file")
		}
		_, e = fmt.Fprintf(out, "Restore candidate revision %d created. Offline switch required; review potentially re-enabled credentials.\n", st.Revision)
		return e
	case "management-import", "management-import-legacy":
		if len(args) != 5 {
			return errors.New("usage: management-import <devices.json> <domains.txt> <direct-hosts.txt> <new-state.json>; management-import-legacy <device-id> <domains.txt> <direct-hosts.txt> <new-state.json>")
		}
		domains, e := readImportPolicy(args[2], portal, false)
		if e != nil {
			return e
		}
		direct, e := readImportPolicy(args[3], portal, true)
		if e != nil {
			return e
		}
		devices := []deviceEntry{}
		var code string
		if op == "management-import" {
			raw, e := readRegularBounded(args[1], maxDeviceFile, true)
			if e != nil {
				return errors.New("device catalog must be a readable private regular file")
			}
			f, e := parseDevices(bytes.NewReader(raw))
			if e != nil {
				return errors.New("device catalog invalid")
			}
			for id, d := range f {
				devices = append(devices, deviceEntry{id, hex.EncodeToString(d.activation[:]), hex.EncodeToString(d.doh[:])})
			}
		} else {
			if !validDeviceID(args[1]) {
				return errors.New("invalid device id")
			}
			a, e := parseDigest(get("ACTIVATION_SHA256"))
			if e != nil || a == admin {
				return errors.New("legacy activation digest invalid or conflicts with administrator")
			}
			// One old shared network becomes one managed device. Always issue a separate
			// DoH credential; never copy a shared activation hash into its DoH slot.
			var d [32]byte
			code, d, e = freshDeviceCode()
			if e != nil {
				return errors.New("could not generate independent DoH code")
			}
			devices = append(devices, deviceEntry{args[1], hex.EncodeToString(a[:]), hex.EncodeToString(d[:])})
		}
		st := managedState{Schema: 1, Revision: 1, Domains: domains, DirectHosts: direct, Devices: devices, Audit: []auditEvent{{Revision: 1, At: time.Now().UTC(), Action: "initialize"}}}
		p, e := prepareManaged(st, portal, admin)
		if e != nil {
			return errors.New("import configuration invalid; no state created")
		}
		if e = writeManaged(args[4], p.state, true); e != nil {
			return errors.New("import not saved; destination must be a new writable file")
		}
		if code != "" {
			_, e = fmt.Fprintf(out, "Imported one legacy activation digest. New independent DoH code (shown once): %s\n", code)
			return e
		}
		_, e = fmt.Fprintf(out, "Imported %d devices and %d selected / %d direct rules. Existing individual credentials preserved.\n", len(p.devices), len(domains), len(direct))
		return e
	default:
		return errors.New("unknown management operation")
	}
}

// Open regular, bounded files only. Secret-bearing inputs must be private.
func readRegularBounded(path string, max int64, private bool) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > max || (private && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("invalid input file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() || (private && actual.Mode().Perm()&0077 != 0) {
		return nil, errors.New("input file changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errors.New("input file unreadable or oversized")
	}
	return b, nil
}
func readImportPolicy(path, portal string, direct bool) ([]string, error) {
	raw, e := readRegularBounded(path, 256*1024, false)
	if e != nil {
		return nil, errors.New("policy input must be a readable regular file within 256 KiB")
	}
	if !direct {
		list, e := parseDomains(raw, portal)
		if e != nil {
			return nil, errors.New("invalid selected domain catalog; no import performed")
		}
		if list == nil {
			list = []string{}
		}
		return list, nil
	}
	m, e := parseDirectHosts(raw, portal)
	if e != nil {
		return nil, errors.New("invalid exact direct-host catalog; no import performed")
	}
	list := make([]string, 0, len(m))
	for host := range m {
		list = append(list, host)
	}
	return list, nil
}
