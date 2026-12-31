package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type member struct {
	name string
	kind byte
	data []byte
	mode int64
	link string
}

func validMembers() []member {
	var ms []member
	for _, n := range append(append([]string{}, requiredFiles...), legacyUIFiles...) {
		data := []byte("fixture\n")
		if n == ".env.example" {
			data = []byte("PUBLIC_IP=203.0.113.10\nPUBLIC_HOSTNAME=dns.example.net\nACTIVATION_SHA256=\nDOH_SHA256=\nADMIN_SHA256=\nDEVICES_PATH=\n")
		}
		if strings.HasPrefix(n, "config/") {
			data = []byte("# empty\n")
		}
		mode := int64(0644)
		if executable(n) {
			mode = 0755
		}
		ms = append(ms, member{n, tar.TypeReg, data, mode, ""})
	}
	return append(ms, member{"third_party/test-dep/LICENSE", tar.TypeReg, []byte("license"), 0644, ""})
}
func archiveFixture(t *testing.T, ms []member) []byte {
	t.Helper()
	var buf bytes.Buffer
	g := gzip.NewWriter(&buf)
	w := tar.NewWriter(g)
	for _, m := range ms {
		h := &tar.Header{Name: m.name, Typeflag: m.kind, Mode: m.mode, Size: int64(len(m.data)), Linkname: m.link}
		if e := w.WriteHeader(h); e != nil {
			t.Fatal(e)
		}
		if len(m.data) > 0 {
			if _, e := w.Write(m.data); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if e := g.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}
func TestArchiveLayoutAndStaging(t *testing.T) {
	raw := archiveFixture(t, validMembers())
	entries, e := parseArchive(raw)
	if e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(t.TempDir(), "candidate")
	r := releaseReport{SHA256: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40), Architecture: "amd64", Files: len(entries)}
	if e = stage(dest, entries, r); e != nil {
		t.Fatal(e)
	}
	if e = stage(dest, entries, r); e == nil {
		t.Fatal("overwrote destination")
	}
	if _, e = os.Stat(filepath.Join(dest, ".release-verified.json")); e != nil {
		t.Fatal(e)
	}
	for _, f := range []string{"bin/smartdns-gateway-linux", ".env.example"} {
		info, e := os.Stat(filepath.Join(dest, f))
		if e != nil {
			t.Fatal(e)
		}
		want := os.FileMode(0600)
		if executable(f) {
			want = 0700
		}
		if info.Mode().Perm() != want {
			t.Fatal("wrong file mode", f)
		}
	}
	if _, e = os.Stat(filepath.Join(dest, ".env")); !os.IsNotExist(e) {
		t.Fatal("live config staged")
	}
}
func TestUnsafeArchiveRejected(t *testing.T) {
	for _, m := range []member{
		{"../escape", tar.TypeReg, []byte("bad"), 0644, ""},
		{"/", tar.TypeDir, nil, 0755, ""},
		{"/abs", tar.TypeReg, []byte("bad"), 0644, ""},
		{"config/../.env", tar.TypeReg, []byte("bad"), 0644, ""},
		{".env", tar.TypeReg, []byte("bad"), 0600, ""},
		{"managed/state.json", tar.TypeReg, []byte("bad"), 0600, ""},
		{"third_party/x/LICENSE", tar.TypeSymlink, nil, 0777, "/etc/passwd"},
		{"third_party/y/LICENSE", tar.TypeLink, nil, 0644, "LICENSE"},
		{"third_party/z/LICENSE", tar.TypeReg, []byte("bad"), 04755, ""},
		{"README.md", tar.TypeReg, []byte("duplicate"), 0644, ""},
	} {
		t.Run(m.name, func(t *testing.T) {
			raw := archiveFixture(t, append(validMembers(), m))
			if _, e := parseArchive(raw); e == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	for _, name := range []string{"config/domains.txt", ".env.example", "bin/smartdns-gateway-linux"} {
		ms := validMembers()
		for i := range ms {
			if ms[i].name == name {
				switch name {
				case "config/domains.txt":
					ms[i].data = []byte("example.com")
				case ".env.example":
					ms[i].data = []byte("PUBLIC_IP=8.8.8.8\n")
				case "bin/smartdns-gateway-linux":
					ms[i].mode = 0644
				}
			}
		}
		if _, e := parseArchive(archiveFixture(t, ms)); e == nil {
			t.Fatalf("bad release accepted: %s", name)
		}
	}
	ms := validMembers()
	raw := archiveFixture(t, ms)
	if _, e := parseArchive(raw[:len(raw)-4]); e == nil {
		t.Fatal("truncated gzip accepted")
	}
	if _, e := parseArchive(append(append([]byte{}, raw...), raw...)); e == nil {
		t.Fatal("concatenated gzip accepted")
	}
	if _, e := parseArchive(append(append([]byte{}, raw...), 0)); e == nil {
		t.Fatal("trailing bytes accepted")
	}
	if _, _, e := verify(raw, strings.Repeat("0", 64), strings.Repeat("a", 40), "amd64"); e == nil {
		t.Fatal("wrong checksum accepted")
	}
	h := sha256.Sum256(raw)
	if _, _, e := verify(raw, hex.EncodeToString(h[:]), strings.Repeat("a", 40), "amd64"); e == nil {
		t.Fatal("fake binary accepted")
	}
}

func TestNextUIArchiveLayout(t *testing.T) {
	ms := validMembers()
	filtered := []member{}
	for _, m := range ms {
		legacy := false
		for _, p := range legacyUIFiles {
			if p == m.name {
				legacy = true
			}
		}
		if !legacy {
			filtered = append(filtered, m)
		}
	}
	for _, p := range nextUIFiles {
		filtered = append(filtered, member{p, tar.TypeReg, []byte("fixture"), 0644, ""})
	}
	filtered = append(filtered, member{"site/_next/static/chunks/app.js", tar.TypeReg, []byte("fixture"), 0644, ""}, member{"site/_next/static/css/main.css", tar.TypeReg, []byte("fixture"), 0644, ""})
	if _, e := parseArchive(archiveFixture(t, filtered)); e != nil {
		t.Fatal(e)
	}
	for _, extra := range []member{{"site/admin.js", tar.TypeReg, []byte("legacy"), 0644, ""}, {"site/_next/static/secret.env", tar.TypeReg, []byte("private"), 0644, ""}, {"site/_next/static/.private.js", tar.TypeReg, []byte("private"), 0644, ""}} {
		if _, e := parseArchive(archiveFixture(t, append(append([]member{}, filtered...), extra))); e == nil {
			t.Fatal("mixed or unsafe export accepted", extra.name)
		}
	}
}
