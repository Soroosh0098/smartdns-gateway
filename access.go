package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const probeTTL = time.Minute

type probe struct {
	until time.Time
	seen  bool
}
type lease struct {
	until  time.Time
	window time.Time
	count  int
	grants map[string]time.Time
	static map[string]time.Time
}
type service struct {
	management                                                        *management
	dashboard                                                         *dashboardGateway
	dashboardPath, dashboardJobs, dashboardArchives, installationHost string
	certFile, keyFile                                                 string
	adblock                                                           atomic.Pointer[adblockRuntime]
	adblockBlocked                                                    atomic.Uint64
	adblockRefreshing                                                 atomic.Bool
	ip                                                                netip.Addr
	ip6                                                               netip.Addr
	aliases                                                           []string
	aliasCertCaches                                                   map[string]*certificateCache
	hash                                                              [32]byte
	dohHash                                                           [32]byte
	domain                                                            string
	leaseTTL                                                          time.Duration
	httpPublic, httpDoH, httpAdmin                                    sourceBudget
	probeCreation, activationAttempts, adminLoginAttempts             sourceBudget
	roamingWrites                                                     sourceBudget
	policyPreviews                                                    sourceBudget
	adminSessions                                                     adminSessionStore
	releaseDiscovery                                                  releaseDiscoveryCache
	httpRateLimited, probeRateLimited, activationRateLimited          atomic.Uint64
	certCache                                                         certificateCache
	onboardingOnce                                                    sync.Once
	onboardingPNG                                                     []byte
	customCertificate                                                 bool
	domains                                                           []string
	directHosts                                                       map[string]bool
	ruleIndex                                                         policyIndex
	domainMu                                                          sync.RWMutex
	bootstrapWindow                                                   time.Time
	bootstrapCount                                                    int
	mu                                                                sync.Mutex
	leases                                                            map[netip.Addr]*lease
	probes                                                            map[string]probe
	dnsSlots                                                          chan struct{}
	proxySlots                                                        chan struct{}
	devices                                                           map[string]deviceCredential
	devicePolicies                                                    map[string]deviceAccess
	roamingPath                                                       string
	leaseRevision                                                     uint64
	persistedRevision                                                 uint64
	persistedRoaming                                                  map[string]roamingGrant
	roamingLastCheckpoint                                             time.Time
	roamingRestored                                                   int
	roamingCheckpointFailures                                         uint64
	relayConns                                                        map[netip.Addr]map[net.Conn]struct{}
	upstreams                                                         []upstreamConfig
	upstreamHealth                                                    [4]upstreamCounters
	cache                                                             *dnsCache
	adminHash                                                         [32]byte
	started                                                           time.Time
	queries, upstreamAttempts, upstreamSuccesses, upstreamFailures    atomic.Uint64
	resolution                                                        resolutionMetrics
	dnsBusy                                                           atomic.Uint64
}

var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range forbidden {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
func addrIP(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	h, _, e := net.SplitHostPort(a.String())
	if e != nil {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(h)
	return ip.Unmap()
}

const legacyDevice = ""

func (s *service) allowed(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.leases[ip]
	return l != nil && time.Now().Before(l.until)
}
func (s *service) permitDNS(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.leases[ip]
	now := time.Now()
	if l == nil || !now.Before(l.until) {
		return false
	}
	if now.Sub(l.window) >= time.Second {
		l.window = now
		l.count = 0
	}
	if l.count >= 200 {
		return false
	}
	l.count++
	return true
}
func (s *service) authenticateLocked(code string, doh bool) (string, bool) {
	if len(code) != 64 {
		return "", false
	}
	hash := sha256.Sum256([]byte(code))
	if s.devices == nil {
		digest := s.hash
		if doh {
			digest = s.dohHash
		}
		return legacyDevice, digest != ([32]byte{}) && subtle.ConstantTimeCompare(hash[:], digest[:]) == 1
	}
	// Hash the presented code only once and search every bounded catalog entry.
	// Continue scanning after a match instead of leaking the match position.
	matched := ""
	valid := false
	now := time.Now()
	for id, device := range s.devices {
		digest := device.activation
		if doh {
			digest = device.doh
		}
		if subtle.ConstantTimeCompare(hash[:], digest[:]) == 1 && !s.devicePolicies[id].Disabled && !s.devicePolicies[id].expired(now) {
			matched = id
			valid = true
		}
	}
	return matched, valid
}
func (s *service) validCredential(code string, doh bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.authenticateLocked(code, doh)
	return ok
}
func (s *service) closeRelaysLocked(ip netip.Addr) {
	for conn := range s.relayConns[ip] {
		_ = conn.Close()
	}
	delete(s.relayConns, ip)
}
func (s *service) refreshLeaseLocked(ip netip.Addr, l *lease, now time.Time) {
	l.until = time.Time{}
	for id, until := range l.grants {
		if !now.Before(until) {
			delete(l.grants, id)
			continue
		}
		if until.After(l.until) {
			l.until = until
		}
	}
	for id, until := range l.static {
		if !now.Before(until) {
			delete(l.static, id)
			continue
		}
		if until.After(l.until) {
			l.until = until
		}
	}
	if len(l.grants) == 0 && len(l.static) == 0 {
		delete(s.leases, ip)
		s.closeRelaysLocked(ip)
	}
}
func (s *service) sweepLocked(now time.Time) {
	for ip, l := range s.leases {
		s.refreshLeaseLocked(ip, l, now)
	}
}
func (s *service) sweepLeases() { s.mu.Lock(); defer s.mu.Unlock(); s.sweepLocked(time.Now()) }

// Authentication and granting are atomic with credential reload, so a revoked credential cannot grant a stale lease.
func (s *service) activateCredential(ip netip.Addr, code string, doh bool) (authenticated, granted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.authenticateLocked(code, doh)
	if !ok {
		return false, false
	}
	if !s.clientAddressAllowed(ip) {
		return true, false
	}
	now := time.Now()
	s.sweepLocked(now)
	if s.management == nil && s.leases[ip] == nil && len(s.leases) >= 128 {
		return true, false
	}
	p := s.devicePolicies[id]
	// A static grant is independent of roaming; using it does not create a
	// fallback dynamic lease that could survive static revocation.
	if static, _, active := p.staticGrant(now); active && static == ip {
		return true, true
	}
	until := p.capExpiry(now.Add(p.ttl(s.leaseTTL)))
	if err := s.checkpointActivationLocked(id, ip, until, now); err != nil {
		s.roamingCheckpointFailures++
		// Do not log request-dependent failures individually. A healthy
		// existing grant may continue until its original expiry.
		// A write failure never moves or extends a grant. A still-valid
		// grant on this address can continue until its original expiry.
		if l := s.leases[ip]; l != nil && now.Before(l.grants[id]) {
			return true, true
		}
		return true, false
	}
	if id != legacyDevice {
		for old, l := range s.leases {
			if old != ip {
				delete(l.grants, id)
				s.refreshLeaseLocked(old, l, now)
			}
		}
	}
	l := s.leaseForLocked(ip)
	l.grants[id] = until
	s.refreshLeaseLocked(ip, l, now)
	return true, true
}
func (s *service) replaceDevices(next map[string]deviceCredential) bool {
	if adminConflicts(s.adminHash, next) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replaceDevicesLocked(next)
	return true
}
func (s *service) replaceDevicesLocked(next map[string]deviceCredential) {
	now := time.Now()
	for ip, l := range s.leases {
		for id := range l.grants {
			d, ok := next[id]
			if !ok || s.devices[id] != d {
				delete(l.grants, id)
			}
		}
		s.refreshLeaseLocked(ip, l, now)
	}
	s.devices = maps.Clone(next)
}
func (s *service) registerRelay(conn net.Conn) bool {
	ip := addrIP(conn.RemoteAddr())
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.leases[ip]
	if l == nil || !time.Now().Before(l.until) {
		return false
	}
	if s.relayConns[ip] == nil {
		s.relayConns[ip] = map[net.Conn]struct{}{}
	}
	s.relayConns[ip][conn] = struct{}{}
	return true
}
func (s *service) unregisterRelay(conn net.Conn) {
	ip := addrIP(conn.RemoteAddr())
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.relayConns[ip], conn)
	if len(s.relayConns[ip]) == 0 {
		delete(s.relayConns, ip)
	}
}
func matchToken(code string, hash [32]byte) bool {
	if len(code) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(code))
	return subtle.ConstantTimeCompare(h[:], hash[:]) == 1
}

// The activation response describes this device's actual access, not another
// user's lease on the same carrier NAT address.
func (s *service) activationStatus(ip netip.Addr, code string) (seconds int64, permanent bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.authenticateLocked(code, false)
	if !ok {
		return 0, false
	}
	l := s.leases[ip]
	if l == nil {
		return 0, false
	}
	end := l.grants[id]
	if l.static[id].After(end) {
		end = l.static[id]
	}
	if end.Equal(permanentGrant) {
		return 0, true
	}
	if n := time.Until(end); n > 0 {
		return int64((n + time.Second - 1) / time.Second), false
	}
	return 0, false
}
