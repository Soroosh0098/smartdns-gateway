package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxManagedBytes = 512 * 1024
const maxRevision = 1<<53 - 1
const maxAudit = 200

type auditEvent struct {
	Revision uint64    `json:"revision"`
	At       time.Time `json:"at"`
	Action   string    `json:"action"`
	DeviceID string    `json:"deviceId,omitempty"`
}
type managedState struct {
	Schema         int              `json:"schema"`
	Revision       uint64           `json:"revision"`
	Domains        []string         `json:"domains"`
	DirectHosts    []string         `json:"directHosts"`
	RelayHosts     []string         `json:"relayHosts,omitempty"`
	DirectSuffixes []string         `json:"directSuffixes,omitempty"`
	DenyHosts      []string         `json:"denyHosts,omitempty"`
	DenySuffixes   []string         `json:"denySuffixes,omitempty"`
	PolicyHistory  []policySnapshot `json:"policyHistory,omitempty"`
	Devices        []deviceEntry    `json:"devices"`
	Audit          []auditEvent     `json:"audit"`
	Access         []deviceAccess   `json:"access,omitempty"`
	Adblock        *adblockSettings `json:"adblock,omitempty"`
}
type management struct {
	mu     sync.Mutex
	path   string
	writes bool
	state  managedState
	window time.Time
	count  int
}
type preparedState struct {
	state    managedState
	devices  map[string]deviceCredential
	direct   map[string]bool
	policies map[string]deviceAccess
}

func decodeStrict(r io.Reader, dst any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if e := d.Decode(dst); e != nil {
		return e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func prepareManaged(st managedState, portal string, admin [32]byte) (preparedState, error) {
	var p preparedState
	if st.Schema != 1 || st.Revision < 1 || st.Revision > maxRevision || st.Domains == nil || st.DirectHosts == nil || st.Devices == nil || st.Audit == nil || len(st.Audit) > maxAudit || len(st.Audit) == 0 {
		return p, errors.New("invalid managed state")
	}
	rules, e := normalizePolicy(st.ruleSet(), portal)
	if e != nil {
		return p, e
	}
	st.setRules(rules)
	direct, e := parseDirectHosts([]byte(strings.Join(st.DirectHosts, "\n")), portal)
	if e != nil {
		return p, e
	}
	st.PolicyHistory, e = normalizeHistory(st.PolicyHistory, portal, st.Revision)
	if e != nil {
		return p, e
	}
	if len(st.Devices) > maxDevices {
		return p, errors.New("too many devices")
	}
	data, e := json.Marshal(deviceFile{st.Devices})
	if e != nil {
		return p, e
	}
	devices, e := parseDevices(bytes.NewReader(data))
	if e != nil {
		return p, e
	}
	if adminConflicts(admin, devices) {
		return p, errors.New("conflicting administrator credential")
	}
	slices.SortFunc(st.Devices, func(a, b deviceEntry) int { return strings.Compare(a.ID, b.ID) })
	access, policies, e := normalizeAccess(st.Access, devices, st.Revision)
	if e != nil {
		return p, e
	}
	st.Access = access
	st.Adblock, e = normalizeAdblock(st.Adblock)
	if e != nil {
		return p, e
	}
	var last uint64
	for _, a := range st.Audit {
		if a.Revision <= last || a.Revision > st.Revision || a.At.IsZero() {
			return p, errors.New("invalid audit")
		}
		switch a.Action {
		case "initialize", "policy", "restore", "adblock":
			if a.DeviceID != "" {
				return p, errors.New("invalid audit device")
			}
		case "add", "rotate", "revoke", "access", "renew", "share-import":
			if !validDeviceID(a.DeviceID) {
				return p, errors.New("invalid audit device")
			}
		default:
			return p, errors.New("invalid audit action")
		}
		last = a.Revision
	}
	if last != st.Revision {
		return p, errors.New("invalid audit revision")
	}
	p = preparedState{state: st, devices: devices, direct: direct, policies: policies}
	return p, nil
}
func readManaged(path string, portal string, admin [32]byte) (preparedState, error) {
	var p preparedState
	b, e := readRegularBounded(path, maxManagedBytes, true)
	if e != nil {
		return p, errors.New("managed state unreadable or not private")
	}
	var st managedState
	if e = decodeStrict(bytes.NewReader(b), &st); e != nil {
		return p, e
	}
	return prepareManaged(st, portal, admin)
}
func writeManaged(path string, st managedState, initialize bool) error {
	b, e := json.MarshalIndent(st, "", "  ")
	if e != nil {
		return e
	}
	if len(b)+1 > maxManagedBytes {
		return errors.New("managed state too large")
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".smartdns-managed-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(append(b, '\n')); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if initialize {
		// Link is atomic and refuses to replace an existing state file.
		e = os.Link(f.Name(), path)
	} else {
		e = os.Rename(f.Name(), path)
	}
	if e != nil {
		return e
	}
	// The rename/link has committed. A directory sync warning must not roll runtime back.
	d, e := os.Open(dir)
	if e == nil {
		e = d.Sync()
		_ = d.Close()
	}
	if e != nil {
		appLog.Print("managed state committed; directory sync unavailable")
	}
	return nil
}
func initializeManaged(path string) error {
	st := managedState{Schema: 1, Revision: 1, Domains: []string{}, DirectHosts: []string{}, Devices: []deviceEntry{}, Audit: []auditEvent{{Revision: 1, At: time.Now().UTC(), Action: "initialize"}}}
	return writeManaged(path, st, true)
}

func (s *service) adminCredentialValid(r *http.Request) bool {
	return s.adminAuthenticated(r, false)
}
func (s *service) adminAuthorized(w http.ResponseWriter, r *http.Request) bool {
	if s.adminHash == ([32]byte{}) {
		http.NotFound(w, r)
		return false
	}
	if !s.adminAuthenticated(r, true) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="SmartDNS administration"`)
		http.Error(w, "unauthorized", 401)
		return false
	}
	return true
}

type managementRequest struct {
	Revision       uint64           `json:"revision"`
	Action         string           `json:"action,omitempty"`
	ID             string           `json:"id,omitempty"`
	Domains        []string         `json:"domains,omitempty"`
	DirectHosts    []string         `json:"directHosts,omitempty"`
	RelayHosts     []string         `json:"relayHosts,omitempty"`
	DirectSuffixes []string         `json:"directSuffixes,omitempty"`
	DenyHosts      []string         `json:"denyHosts,omitempty"`
	DenySuffixes   []string         `json:"denySuffixes,omitempty"`
	Access         *accessEdit      `json:"access,omitempty"`
	Codes          *generatedCodes  `json:"codes,omitempty"`
	Adblock        *adblockSettings `json:"adblock,omitempty"`
}
type generatedCodes struct {
	Activation string `json:"activation"`
	DoH        string `json:"doh"`
}
type managementResponse struct {
	Revision uint64          `json:"revision"`
	Codes    *generatedCodes `json:"codes,omitempty"`
}

func (s *service) managementAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	m := s.management
	if m == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/admin/management" {
		m.mu.Lock()
		defer m.mu.Unlock()
		ids := make([]string, 0, len(m.state.Devices))
		for _, d := range m.state.Devices {
			ids = append(ids, d.ID)
		}
		access := slices.Clone(m.state.Access)
		shareable := []string{}
		for i := range access {
			if access[i].SealedCodes != "" {
				shareable = append(shareable, access[i].ID)
			}
			access[i].SealedCodes = ""
		}
		if access == nil {
			access = []deviceAccess{}
		}
		jsonReply(w, 200, map[string]any{"revision": m.state.Revision, "writeEnabled": m.writes, "domains": m.state.Domains, "directHosts": m.state.DirectHosts,
			"relayHosts": emptyRuleList(m.state.RelayHosts), "directSuffixes": emptyRuleList(m.state.DirectSuffixes), "denyHosts": emptyRuleList(m.state.DenyHosts), "denySuffixes": emptyRuleList(m.state.DenySuffixes), "policyHistory": historySummaries(m.state.PolicyHistory),
			"adblock": s.adblockStatus(), "shareable": shareable, "devices": ids, "audit": m.state.Audit, "access": access, "defaultLeaseSeconds": int64(s.leaseTTL.Seconds()), "roamingPersistent": s.roamingPath != ""})
		return
	}
	device := r.Method == "POST" && r.URL.Path == "/api/admin/management/device"
	policy := r.Method == "PUT" && r.URL.Path == "/api/admin/management/policy"
	adblock := r.Method == "PUT" && r.URL.Path == "/api/admin/management/adblock"
	if !device && !policy && !adblock {
		http.Error(w, "method not allowed", 405)
		return
	}
	if !m.writes {
		http.Error(w, "management writes disabled", 403)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON required", 415)
		return
	}
	now := time.Now()
	m.mu.Lock()
	if now.Sub(m.window) >= time.Minute {
		m.window = now
		m.count = 0
	}
	if m.count >= 20 {
		m.mu.Unlock()
		http.Error(w, "rate limit", 429)
		return
	}
	m.count++
	m.mu.Unlock()
	// Slow request bodies must not hold the state or snapshot lock.
	var req managementRequest
	if e := decodeStrict(http.MaxBytesReader(w, r.Body, maxManagedBytes), &req); e != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.dashboardPending("gateway") {
		http.Error(w, "gateway operation pending", 409)
		return
	}
	if req.Revision != m.state.Revision || req.Revision >= maxRevision {
		http.Error(w, "revision conflict; refresh", 409)
		return
	}
	next := m.state
	next.Domains = slices.Clone(next.Domains)
	next.DirectHosts = slices.Clone(next.DirectHosts)
	next.Devices = slices.Clone(next.Devices)
	next.Audit = slices.Clone(next.Audit)
	next.Access = slices.Clone(next.Access)
	event := auditEvent{Revision: next.Revision + 1, At: now.UTC()}
	var codes *generatedCodes
	if req.Adblock != nil && !adblock {
		http.Error(w, "invalid adblock request", 400)
		return
	}
	if adblock {
		if req.Adblock == nil || req.ID != "" || req.Action != "" || req.Access != nil || req.Codes != nil || req.Domains != nil || req.DirectHosts != nil || req.RelayHosts != nil || req.DirectSuffixes != nil || req.DenyHosts != nil || req.DenySuffixes != nil {
			http.Error(w, "invalid adblock request", 400)
			return
		}
		current := s.adblock.Load()
		if req.Adblock.Enabled && (current == nil || len(current.catalog.domains) == 0) {
			http.Error(w, "adblock list not installed", 409)
			return
		}
		next.Adblock = req.Adblock
		event.Action = "adblock"
	} else if device {
		if !validDeviceID(req.ID) || req.Domains != nil || req.DirectHosts != nil || req.RelayHosts != nil || req.DirectSuffixes != nil || req.DenyHosts != nil || req.DenySuffixes != nil {
			http.Error(w, "invalid device request", 400)
			return
		}
		pos := slices.IndexFunc(next.Devices, func(d deviceEntry) bool { return d.ID == req.ID })
		event.Action = req.Action
		event.DeviceID = req.ID
		if req.Action != "access" && req.Action != "add" && req.Action != "renew" && req.Access != nil {
			http.Error(w, "access settings require access action", 400)
			return
		}
		if req.Codes != nil && req.Action != "share-import" {
			http.Error(w, "invalid credential import", 400)
			return
		}
		accessPos := slices.IndexFunc(next.Access, func(p deviceAccess) bool { return p.ID == req.ID })
		switch req.Action {
		case "share-import":
			if pos < 0 || req.Codes == nil {
				http.Error(w, "invalid credential import", 400)
				return
			}
			d := next.Devices[pos]
			a, errA := parseDigest(d.Activation)
			h, errH := parseDigest(d.DoH)
			if errA != nil || errH != nil || !matchToken(req.Codes.Activation, a) || !matchToken(req.Codes.DoH, h) {
				http.Error(w, "credentials do not match this client", 400)
				return
			}
			sealed, err := sealClientCodes(s.adminHash, req.ID, *req.Codes)
			if err != nil {
				http.Error(w, "credential storage unavailable", 503)
				return
			}
			p := deviceAccess{ID: req.ID}
			if accessPos >= 0 {
				p = next.Access[accessPos]
			}
			p.SealedCodes = sealed
			if accessPos < 0 {
				next.Access = append(next.Access, p)
			} else {
				next.Access[accessPos] = p
			}
			codes = req.Codes
		case "access":
			if pos < 0 || req.Access == nil {
				http.Error(w, "invalid access request", 400)
				return
			}
			a := req.Access
			previous := deviceAccess{ID: req.ID}
			if accessPos >= 0 {
				previous = next.Access[accessPos]
			}
			p, err := editedAccess(previous, *a, event.Revision, now, s.ip.String(), false)
			if err != nil {
				http.Error(w, "invalid client access settings", 400)
				return
			}
			if accessPos < 0 {
				next.Access = append(next.Access, p)
			} else {
				next.Access[accessPos] = p
			}
		case "renew":
			if pos < 0 || req.Access == nil || req.Access.DurationDays < 1 || req.Access.ExpiresAt != nil || req.Access.Label != "" || req.Access.Disabled || req.Access.LeaseSeconds != 0 || req.Access.StaticIP != "" || req.Access.StaticUntil != 0 {
				http.Error(w, "invalid renewal", 400)
				return
			}
			previous := deviceAccess{ID: req.ID}
			if accessPos >= 0 {
				previous = next.Access[accessPos]
			}
			if previous.ExpiresAt == 0 {
				http.Error(w, "permanent client; edit expiry instead", 400)
				return
			}
			expiry, err := clientExpiry(previous.ExpiresAt, *req.Access, now, true)
			if err != nil {
				http.Error(w, "invalid renewal", 400)
				return
			}
			previous.ExpiresAt = expiry
			// Extending a subscription does not invalidate already-active leases.
			next.Access[accessPos] = previous

		case "add", "rotate":
			if (req.Action == "add" && (pos >= 0 || len(next.Devices) >= maxDevices)) || (req.Action == "rotate" && pos < 0) {
				http.Error(w, "device conflict", 409)
				return
			}
			ac, a, e := freshDeviceCode()
			if e != nil {
				http.Error(w, "credential generation failed", 503)
				return
			}
			dc, d, e := freshDeviceCode()
			if e != nil {
				http.Error(w, "credential generation failed", 503)
				return
			}
			entry := deviceEntry{req.ID, hex.EncodeToString(a[:]), hex.EncodeToString(d[:])}
			if pos < 0 {
				next.Devices = append(next.Devices, entry)
			} else {
				next.Devices[pos] = entry
				if accessPos >= 0 {
					// Rotation explicitly invalidates all existing access,
					// including static grants. Retain label and policy.
					next.Access[accessPos].StaticIP = ""
					next.Access[accessPos].StaticUntil = 0
					next.Access[accessPos].Generation = event.Revision
				}
			}
			codes = &generatedCodes{ac, dc}
			p := deviceAccess{ID: req.ID, Generation: event.Revision}
			if accessPos >= 0 {
				p = next.Access[accessPos]
			}
			if req.Action == "add" && req.Access != nil {
				var err error
				p, err = editedAccess(p, *req.Access, event.Revision, now, s.ip.String(), true)
				if err != nil {
					http.Error(w, "invalid client settings", 400)
					return
				}
			}
			p.SealedCodes, e = sealClientCodes(s.adminHash, req.ID, *codes)
			if e != nil {
				http.Error(w, "credential storage unavailable", 503)
				return
			}
			if accessPos < 0 {
				next.Access = append(next.Access, p)
			} else {
				next.Access[accessPos] = p
			}
		case "revoke":
			if pos < 0 {
				http.Error(w, "device conflict", 409)
				return
			}
			next.Devices = slices.Delete(next.Devices, pos, pos+1)
			if accessPos >= 0 {
				next.Access = slices.Delete(next.Access, accessPos, accessPos+1)
			}
		default:
			http.Error(w, "invalid action", 400)
			return
		}
	} else {
		if req.ID != "" || req.Action != "" || req.Domains == nil || req.DirectHosts == nil || req.Access != nil || req.Codes != nil {
			http.Error(w, "both rule arrays required", 400)
			return
		}
		next.Domains = req.Domains
		next.DirectHosts = req.DirectHosts
		// Old operator clients may omit the four new lists. Omission
		// preserves them; an explicit empty array clears that list.
		if req.RelayHosts != nil {
			next.RelayHosts = req.RelayHosts
		}
		if req.DirectSuffixes != nil {
			next.DirectSuffixes = req.DirectSuffixes
		}
		if req.DenyHosts != nil {
			next.DenyHosts = req.DenyHosts
		}
		if req.DenySuffixes != nil {
			next.DenySuffixes = req.DenySuffixes
		}
		event.Action = "policy"
		next.PolicyHistory = withPolicyHistory(m.state, now)
	}
	next.Revision++
	next.Audit = append(next.Audit, event)
	if len(next.Audit) > maxAudit {
		next.Audit = next.Audit[len(next.Audit)-maxAudit:]
	}
	prepared, e := prepareManaged(next, s.domain, s.adminHash)
	if e == nil {
		e = validateAliasPolicy(s.aliases, prepared.state.ruleSet(), prepared.state.PolicyHistory, prepared.state.Revision)
	}
	if e != nil {
		http.Error(w, "invalid management configuration", 400)
		return
	}
	lock, e := os.OpenFile(m.path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		http.Error(w, "state locked or not writable", 409)
		return
	}
	_ = lock.Close()
	defer os.Remove(m.path + ".lock")
	current, e := readManaged(m.path, s.domain, s.adminHash)
	if e != nil || !reflect.DeepEqual(current.state, m.state) {
		http.Error(w, "state changed on disk; restart or investigate", 409)
		return
	}
	prepared.state = trimHistoryToState(prepared.state)
	if e = writeManaged(m.path, prepared.state, false); e != nil {
		http.Error(w, "could not save state", 503)
		return
	}
	s.domainMu.Lock()
	s.mu.Lock()
	s.installRuleIndexLocked(prepared.state.ruleSet())
	if adblock {
		current := s.adblock.Load()
		var catalog adblockCatalog
		if current != nil {
			catalog = current.catalog
		}
		s.adblock.Store(mountAdblock(catalog, prepared.state.Adblock))
	}
	s.replaceAccessLocked(prepared.devices, prepared.policies, prepared.state.Revision)
	m.state = prepared.state
	s.mu.Unlock()
	s.domainMu.Unlock()
	jsonReply(w, 200, managementResponse{m.state.Revision, codes})
}

func managementInitCLI(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: management-init <state.json>")
	}
	if e := initializeManaged(args[0]); e != nil {
		return errors.New("cannot initialize managed state; create private directory and use a new file")
	}
	_, e := fmt.Fprintln(out, "Managed state initialized. Enable managed mode explicitly and configure a separate administrator credential.")
	return e
}
