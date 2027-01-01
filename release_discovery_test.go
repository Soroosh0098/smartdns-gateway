package main

import (
	"fmt"
	"net/http/httptest"
	"testing"
)

func TestReleaseDiscoveryFixedTrustBoundary(t *testing.T) {
	raw := []byte(`[
 {"tag_name":"v9.0.0","draft":true,"prerelease":false,"published_at":"2027-01-01T00:00:00Z"},
 {"tag_name":"v0.20.0-dev-aaaaaaaaaaaa","prerelease":true,"published_at":"2027-01-01T00:00:00Z"},
 {"tag_name":"v0.9.9","published_at":"2027-01-01T00:00:00Z","html_url":"https://malicious.test"},
 {"tag_name":"v0.21.0-dev-bbbbbbbbbbbb","prerelease":true,"published_at":"2027-01-01T00:00:00Z"},
 {"tag_name":"javascript:alert(1)","published_at":"2027-01-01T00:00:00Z"},
 {"tag_name":"v0.20.0","published_at":"2027-01-01T00:00:00Z"},
 {"tag_name":"v1.0.0-rc.1","prerelease":true,"published_at":"2027-01-01T00:00:00Z"}
 ]`)
	result, e := parseReleases(raw, "0.20.0-dev")
	if e != nil || result.Stable == nil || result.Preview == nil || result.Stable.Tag != "v0.20.0" || result.Preview.Tag != "v1.0.0-rc.1" || !result.Stable.Newer || !result.Preview.Newer {
		t.Fatal(fmt.Sprint(result), e)
	}
	if result.Stable.URL != releaseWebURL+result.Stable.Tag {
		t.Fatal("untrusted response URL used")
	}
	// Anonymous access cannot trigger an external request.
	s := fixture()
	_, _, d := testDevice('e')
	s.adminHash = d.activation
	w := httptest.NewRecorder()
	s.api(w, httptest.NewRequest("GET", "/api/admin/releases", nil))
	if w.Code != 401 || !s.releaseDiscovery.attempt.IsZero() {
		t.Fatal("unauthenticated update check permitted", w.Code)
	}
}
