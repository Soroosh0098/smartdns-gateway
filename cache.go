package main

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheKey struct {
	name          string
	qtype, qclass uint16
	do, cd, ad    bool
}

const maxCacheCost = 8 * 1024 * 1024

type cacheEntry struct {
	key             cacheKey
	message         *dns.Msg
	stored, expires time.Time
	cost            int
}
type dnsCache struct {
	mu           sync.Mutex
	capacity     int
	maxTTL       time.Duration
	entries      map[cacheKey]*list.Element
	order        *list.List
	hits, misses uint64
	cost         int
}

func newDNSCache(size int, ttl time.Duration) *dnsCache {
	return &dnsCache{capacity: size, maxTTL: ttl, entries: make(map[cacheKey]*list.Element), order: list.New()}
}
func keyFor(q *dns.Msg) cacheKey {
	question := q.Question[0]
	do := false
	if opt := q.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	return cacheKey{canonical(question.Name), question.Qtype, question.Qclass, do, q.CheckingDisabled, q.AuthenticatedData}
}
func (c *dnsCache) remove(e *list.Element) {
	entry := e.Value.(*cacheEntry)
	c.cost -= entry.cost
	delete(c.entries, entry.key)
	c.order.Remove(e)
}
func (c *dnsCache) prune(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if !now.Before(e.Value.(*cacheEntry).expires) {
			c.remove(e)
		}
	}
}
func (c *dnsCache) get(q *dns.Msg, now time.Time) *dns.Msg {
	if c == nil || c.capacity <= 0 {
		return nil
	}
	key := keyFor(q)
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		c.misses++
		return nil
	}
	entry := e.Value.(*cacheEntry)
	if now.Before(entry.stored) || !now.Before(entry.expires) {
		c.remove(e)
		c.misses++
		return nil
	}
	c.hits++
	c.order.MoveToFront(e)
	m := entry.message.Copy()
	age := uint32(now.Sub(entry.stored) / time.Second)
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				if rr.Header().Ttl > age {
					rr.Header().Ttl -= age
				} else {
					rr.Header().Ttl = 0
				}
			}
		}
	}
	return replyFor(q, m)
}

// TTL is bounded by the shortest record. RFC 2308 negative caching requires an enclosing SOA.
// Never retain truncated, oversized, error, zero-TTL, or client-specific EDNS responses.
func cacheLifetime(q, m *dns.Msg, now time.Time, capTTL time.Duration) (time.Duration, bool) {
	if m == nil || m.Truncated || m.Len() > 8192 || capTTL <= 0 {
		return 0, false
	}
	negative := m.Rcode == dns.RcodeNameError || (m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0)
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return 0, false
	}
	min := capTTL
	hadRR := false
	if negative {
		found := false
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok && dns.IsSubDomain(soa.Hdr.Name, q.Question[0].Name) {
				found = true
				ttl := soa.Hdr.Ttl
				if soa.Minttl < ttl {
					ttl = soa.Minttl
				}
				if ttl == 0 {
					return 0, false
				}
				if d := time.Duration(ttl) * time.Second; d < min {
					min = d
				}
			}
		}
		if !found {
			return 0, false
		}
	}
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if opt, ok := rr.(*dns.OPT); ok {
				if len(opt.Option) > 0 {
					return 0, false
				}
				continue
			}
			hadRR = true
			ttl := time.Duration(rr.Header().Ttl) * time.Second
			if ttl <= 0 {
				return 0, false
			}
			if ttl < min {
				min = ttl
			}
			if sig, ok := rr.(*dns.RRSIG); ok {
				if !sig.ValidityPeriod(now) {
					return 0, false
				}
				left := time.Duration(int32(sig.Expiration-uint32(now.Unix()))) * time.Second
				if left <= 0 {
					return 0, false
				}
				if left < min {
					min = left
				}
			}
		}
	}
	return min, hadRR && min >= time.Second
}
func (c *dnsCache) put(q, m *dns.Msg, now time.Time) {
	if c == nil || c.capacity <= 0 {
		return
	}
	ttl, ok := cacheLifetime(q, m, now, c.maxTTL)
	if !ok {
		return
	}
	key := keyFor(q)
	cost := m.Len() + 128*(len(m.Answer)+len(m.Ns)+len(m.Extra)) + 256
	if cost > maxCacheCost {
		return
	}
	copy := m.Copy()
	if copy.Rcode == dns.RcodeNameError || (copy.Rcode == dns.RcodeSuccess && len(copy.Answer) == 0) {
		for _, rr := range copy.Ns {
			if soa, ok := rr.(*dns.SOA); ok && soa.Minttl < soa.Hdr.Ttl {
				soa.Hdr.Ttl = soa.Minttl
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		c.remove(e)
	}
	for len(c.entries) >= c.capacity || c.cost+cost > maxCacheCost {
		c.remove(c.order.Back())
	}
	e := c.order.PushFront(&cacheEntry{key, copy, now, now.Add(ttl), cost})
	c.entries[key] = e
	c.cost += cost
}
