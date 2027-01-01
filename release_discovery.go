package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const releaseListURL = "https://api.github.com/repos/Soroosh0098/smartdns-gateway/releases?per_page=20"
const releaseWebURL = "https://github.com/Soroosh0098/smartdns-gateway/releases/tag/"

var releaseTagPattern = regexp.MustCompile(`^v([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-(dev)(?:-([a-f0-9]{12}))?|-(rc\.([0-9]{1,6})))?$`)

type releaseVersion struct{ major, minor, patch, stage, rc int }

func parseReleaseTag(tag string) (releaseVersion, bool) {
	var v releaseVersion
	m := releaseTagPattern.FindStringSubmatch(tag)
	if m == nil {
		return v, false
	}
	v.major, _ = strconv.Atoi(m[1])
	v.minor, _ = strconv.Atoi(m[2])
	v.patch, _ = strconv.Atoi(m[3])
	v.stage = 2
	if m[4] != "" {
		v.stage = 0
	}
	if m[6] != "" {
		v.stage = 1
		v.rc, _ = strconv.Atoi(m[7])
	}
	return v, true
}
func (v releaseVersion) newer(other releaseVersion) bool {
	a, b := []int{v.major, v.minor, v.patch, v.stage, v.rc}, []int{other.major, other.minor, other.patch, other.stage, other.rc}
	for i, n := range a {
		if n != b[i] {
			return n > b[i]
		}
	}
	return false
}

type publicRelease struct {
	Tag        string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Published  time.Time `json:"published_at"`
}
type releaseSummary struct {
	Tag       string    `json:"tag"`
	URL       string    `json:"url"`
	Published time.Time `json:"published"`
	Newer     bool      `json:"newer"`
}
type releaseDiscovery struct {
	Current   string          `json:"current"`
	Commit    string          `json:"commit,omitempty"`
	CheckedAt time.Time       `json:"checkedAt"`
	Stable    *releaseSummary `json:"stable,omitempty"`
	Preview   *releaseSummary `json:"preview,omitempty"`
}
type releaseDiscoveryCache struct {
	mu      sync.Mutex
	value   releaseDiscovery
	attempt time.Time
}

func sourceCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) == 40 {
			return s.Value
		}
	}
	return ""
}
func parseReleases(raw []byte, installed string) (releaseDiscovery, error) {
	out := releaseDiscovery{Current: installed, Commit: sourceCommit(), CheckedAt: time.Now().UTC()}
	var rows []publicRelease
	if json.Unmarshal(raw, &rows) != nil || len(rows) > 20 {
		return out, errors.New("invalid release response")
	}
	local, ok := parseReleaseTag("v" + installed)
	if !ok {
		return out, errors.New("unknown installed version")
	}
	var stable, preview releaseVersion
	for _, r := range rows {
		v, ok := parseReleaseTag(r.Tag)
		if !ok || r.Draft || r.Published.IsZero() || r.Prerelease != (v.stage != 2) {
			continue
		}
		// Only release tags with actual commit suffix are accepted as dev previews.
		if v.stage == 0 && !strings.Contains(r.Tag, "-dev-") {
			continue
		}
		summary := &releaseSummary{Tag: r.Tag, URL: releaseWebURL + r.Tag, Published: r.Published, Newer: v.newer(local)}
		if v.stage == 2 {
			if out.Stable == nil || v.newer(stable) || (v == stable && r.Published.After(out.Stable.Published)) {
				out.Stable = summary
				stable = v
			}
		} else if out.Preview == nil || v.newer(preview) || (v == preview && r.Published.After(out.Preview.Published)) {
			out.Preview = summary
			preview = v
		}
	}
	return out, nil
}
func (s *service) releaseCheckAPI(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	// Single in-flight lookup and a two-minute cache. No tokens, query history,
	// client identifiers, arbitrary URLs, redirects or executable downloads.
	c := &s.releaseDiscovery
	if !c.mu.TryLock() {
		http.Error(w, "release check pending", 409)
		return
	}
	defer c.mu.Unlock()
	now := time.Now()
	if now.Sub(c.attempt) < 2*time.Minute && !c.attempt.IsZero() {
		if c.value.CheckedAt.IsZero() || c.value.CheckedAt.Before(c.attempt) {
			http.Error(w, "release check temporarily unavailable", 503)
			return
		}
		jsonReply(w, 200, c.value)
		return
	}
	c.attempt = now
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, releaseListURL, nil)
	if e != nil {
		http.Error(w, "release check unavailable", 503)
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "SmartDNS-Gateway")
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	defer client.CloseIdleConnections()
	res, e := client.Do(req)
	if e != nil {
		http.Error(w, "release metadata unavailable", 503)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		http.Error(w, "release metadata unavailable", 503)
		return
	}
	const limit = 2 * 1024 * 1024
	raw, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || len(raw) > limit {
		http.Error(w, "invalid release metadata", 503)
		return
	}
	value, e := parseReleases(raw, version)
	if e != nil {
		http.Error(w, "invalid release metadata", 503)
		return
	}
	c.value = value
	jsonReply(w, 200, value)
}
