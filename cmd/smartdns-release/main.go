// smartdns-release verifies and stages an externally built server release.
// It deliberately does not install, restart, or change any running service.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const maxCompressed = 32 << 20
const maxExpanded = 80 << 20
const maxEntries = 256
const module = "github.com/Soroosh0098/smartdns-gateway"

type releaseEntry struct {
	data       []byte
	executable bool
}
type releaseReport struct {
	SHA256       string `json:"sha256"`
	Commit       string `json:"commit"`
	Architecture string `json:"architecture"`
	GoVersion    string `json:"goVersion"`
	Files        int    `json:"files"`
}

var requiredFiles = []string{
	"bin/smartdns-gateway-linux", "Dockerfile", "compose.yaml", "compose.management.yaml", "Caddyfile", ".dockerignore", ".env.example",
	"README.md", "README.fa.md", "LICENSE", "NOTICE.md", "SECURITY.md",
	"site/index.html", "site/admin.html",
	"scripts/init.sh", "docs/security.md", "docs/architecture.md", "docs/verification.md", "docs/management.md", "docs/client-diagnostics.md",
	"config/domains.txt", "config/direct-hosts.txt",
}

func lowerHex(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func safeName(raw string, dir bool) (string, error) {
	if dir && (raw == "." || raw == "./") {
		return "", nil
	}
	if strings.HasPrefix(raw, "./") {
		raw = strings.TrimPrefix(raw, "./")
	}
	if dir {
		raw = strings.TrimSuffix(raw, "/")
	}
	if raw == "" || strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\\:\x00") || path.Clean(raw) != raw {
		return "", errors.New("unsafe archive path")
	}
	for _, p := range strings.Split(raw, "/") {
		if p == "" || p == "." || p == ".." {
			return "", errors.New("unsafe archive path")
		}
		for _, c := range p {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return "", errors.New("unsafe archive path")
			}
		}
	}
	return raw, nil
}

var legacyUIFiles = []string{"site/app.js", "site/style.css", "site/admin.js", "site/admin.css"}
var nextUIFiles = []string{"site/404.html", "site/.smartdns-next-export", "site/third-party-notices.txt"}

func nextAssetName(name string) bool {
	if !strings.HasPrefix(name, "site/_next/static/") {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 4 || len(parts) > 8 {
		return false
	}
	for _, p := range parts[3:] {
		if strings.HasPrefix(p, ".") {
			return false
		}
	}
	return strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css")
}
func allowedFile(name string) bool {
	for _, f := range requiredFiles {
		if name == f {
			return true
		}
	}
	for _, f := range append(append([]string{}, legacyUIFiles...), nextUIFiles...) {
		if name == f {
			return true
		}
	}
	if nextAssetName(name) {
		return true
	}
	if name == "bin/smartdns-release-linux" || name == "docs/release-deployment.md" || name == "docs/ui.md" {
		return true
	}
	parts := strings.Split(name, "/")
	return len(parts) == 3 && parts[0] == "third_party" && !strings.HasPrefix(parts[1], ".") && (parts[2] == "LICENSE" || parts[2] == "PATENTS")
}
func allowedDir(name string) bool {
	switch name {
	case "", "bin", "config", "site", "site/_next", "site/_next/static", "scripts", "docs", "third_party":
		return true
	}
	if strings.HasPrefix(name, "site/_next/static/") {
		parts := strings.Split(name, "/")
		if len(parts) > 7 {
			return false
		}
		for _, p := range parts[3:] {
			if strings.HasPrefix(p, ".") {
				return false
			}
		}
		return true
	}
	parts := strings.Split(name, "/")
	return len(parts) == 2 && parts[0] == "third_party" && !strings.HasPrefix(parts[1], ".")
}
func executable(name string) bool {
	return name == "bin/smartdns-gateway-linux" || name == "bin/smartdns-release-linux" || name == "scripts/init.sh"
}
func parseArchive(raw []byte) (map[string]releaseEntry, error) {
	if len(raw) == 0 || len(raw) > maxCompressed {
		return nil, errors.New("archive size outside limit")
	}
	src := bytes.NewReader(raw)
	gz, e := gzip.NewReader(src)
	if e != nil {
		return nil, errors.New("invalid gzip stream")
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: maxExpanded + 1}
	tr := tar.NewReader(bounded)
	entries := map[string]releaseEntry{}
	seen := map[string]bool{}
	for {
		hdr, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, errors.New("invalid tar archive")
		}
		dir := hdr.Typeflag == tar.TypeDir
		if !dir && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, errors.New("archive contains links or special files")
		}
		name, e := safeName(hdr.Name, dir)
		if e != nil {
			return nil, e
		}
		if seen[name] || len(seen) >= maxEntries {
			return nil, errors.New("duplicate or excessive archive members")
		}
		seen[name] = true
		if hdr.Mode&07000 != 0 {
			return nil, errors.New("unsafe privileged file mode")
		}
		if dir {
			if !allowedDir(name) || hdr.Size != 0 {
				return nil, errors.New("unexpected archive directory")
			}
			continue
		}
		if !allowedFile(name) {
			return nil, errors.New("unexpected archive file")
		}
		if hdr.Size < 0 || hdr.Size > maxExpanded || hdr.Size > bounded.N {
			return nil, errors.New("archive member exceeds size limit")
		}
		if strings.HasPrefix(name, "bin/") && executable(name) && hdr.Mode&0100 == 0 {
			return nil, errors.New("required executable mode missing")
		}
		data, e := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if e != nil || int64(len(data)) != hdr.Size {
			return nil, errors.New("archive member unreadable")
		}
		entries[name] = releaseEntry{data, executable(name)}
	}
	// GNU tar pads to a block boundary. Only zero padding is allowed.
	tail := make([]byte, 8192)
	for {
		n, e := bounded.Read(tail)
		for _, v := range tail[:n] {
			if v != 0 {
				return nil, errors.New("unexpected data after tar archive")
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, errors.New("gzip checksum or payload invalid")
		}
	}
	if bounded.N <= 0 || src.Len() != 0 {
		return nil, errors.New("oversized or concatenated archive")
	}
	for _, name := range requiredFiles {
		if f, ok := entries[name]; !ok || len(f.data) == 0 {
			return nil, fmt.Errorf("required file missing or empty: %s", name)
		}
	}
	if e = verifyUILayout(entries); e != nil {
		return nil, e
	}
	if len(entries["bin/smartdns-gateway-linux"].data) == 0 {
		return nil, errors.New("missing gateway binary")
	}
	foundLicense := false
	for name := range entries {
		if strings.HasPrefix(name, "third_party/") && strings.HasSuffix(name, "/LICENSE") {
			foundLicense = true
		}
	}
	if !foundLicense {
		return nil, errors.New("third-party licenses missing")
	}
	for _, name := range []string{"config/domains.txt", "config/direct-hosts.txt"} {
		for _, line := range strings.Split(string(entries[name].data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				return nil, errors.New("release contains nonempty routing policy")
			}
		}
	}
	if e = verifyTemplate(entries[".env.example"].data); e != nil {
		return nil, e
	}
	return entries, nil
}
func verifyUILayout(entries map[string]releaseEntry) error {
	_, next := entries["site/.smartdns-next-export"]
	js, css := 0, 0
	for n, f := range entries {
		if nextAssetName(n) {
			if len(f.data) == 0 {
				return errors.New("empty UI asset")
			}
			if strings.HasSuffix(n, ".js") {
				js++
			} else {
				css++
			}
		}
	}
	if next {
		for _, n := range nextUIFiles {
			if len(entries[n].data) == 0 {
				return errors.New("incomplete Next.js export")
			}
		}
		for _, n := range legacyUIFiles {
			if _, ok := entries[n]; ok {
				return errors.New("mixed legacy and Next.js UI")
			}
		}
		if js == 0 || css == 0 {
			return errors.New("missing static Next.js assets")
		}
	} else {
		for _, n := range legacyUIFiles {
			if len(entries[n].data) == 0 {
				return errors.New("incomplete legacy UI")
			}
		}
		for _, n := range nextUIFiles {
			if _, ok := entries[n]; ok {
				return errors.New("unexpected partial Next.js UI")
			}
		}
		if js+css > 0 {
			return errors.New("unmarked Next.js asset")
		}
	}
	return nil
}
func verifyTemplate(raw []byte) error {
	required := map[string]string{"PUBLIC_IP": "203.0.113.10", "PUBLIC_HOSTNAME": "dns.example.net", "ACTIVATION_SHA256": "", "DOH_SHA256": "", "ADMIN_SHA256": "", "DEVICES_PATH": ""}
	optional := map[string]string{"LEASE_TTL": "6h", "UPSTREAMS": "'tls://1.1.1.1:853#one.one.one.one,tls://8.8.8.8:853#dns.google'", "CACHE_SIZE": "1024", "CACHE_MAX_TTL": "10m", "DIRECT_HOSTS_PATH": "/app/config/direct-hosts.txt"}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || seen[k] {
			return errors.New("invalid environment template")
		}
		seen[k] = true
		if value, ok := required[k]; ok {
			if v != value {
				return errors.New("non-placeholder environment template")
			}
		} else if value, ok := optional[k]; !ok || v != value {
			return errors.New("unexpected environment template field or value")
		}
	}
	for k := range required {
		if !seen[k] {
			return errors.New("template placeholder missing")
		}
	}
	return nil
}
func verifyBinary(data []byte, commit, arch, expectedPath string) (string, error) {
	f, e := elf.NewFile(bytes.NewReader(data))
	if e != nil {
		return "", errors.New("binary is not a Linux ELF executable")
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN ||
		arch == "amd64" && f.Machine != elf.EM_X86_64 || arch == "arm64" && f.Machine != elf.EM_AARCH64 {
		return "", errors.New("ELF architecture mismatch")
	}
	bi, e := buildinfo.Read(bytes.NewReader(data))
	if e != nil || bi.Path != expectedPath {
		return "", errors.New("Go build identity invalid")
	}
	settings := map[string]string{}
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != "linux" || settings["GOARCH"] != arch || settings["CGO_ENABLED"] != "0" || settings["vcs"] != "git" || settings["vcs.revision"] != commit || settings["vcs.modified"] != "false" {
		return "", errors.New("Go build revision, architecture or clean build mismatch")
	}
	return bi.GoVersion, nil
}
func verify(raw []byte, digest, commit, arch string) (map[string]releaseEntry, releaseReport, error) {
	var empty releaseReport
	if !lowerHex(digest, 64) || !lowerHex(commit, 40) || arch != "amd64" && arch != "arm64" {
		return nil, empty, errors.New("expected SHA-256, full Git commit and amd64/arm64 required")
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != digest {
		return nil, empty, errors.New("SHA-256 mismatch")
	}
	entries, e := parseArchive(raw)
	if e != nil {
		return nil, empty, e
	}
	if marker, ok := entries["site/.smartdns-next-export"]; ok && string(marker.data) != commit+" clean\n" {
		return nil, empty, errors.New("UI export source revision mismatch")
	}
	v, e := verifyBinary(entries["bin/smartdns-gateway-linux"].data, commit, arch, module)
	if e != nil {
		return nil, empty, e
	}
	if f, ok := entries["bin/smartdns-release-linux"]; ok {
		if _, e = verifyBinary(f.data, commit, arch, module+"/cmd/smartdns-release"); e != nil {
			return nil, empty, e
		}
	}
	return entries, releaseReport{digest, commit, arch, v, len(entries)}, nil
}
func readArchive(name string) ([]byte, error) {
	info, e := os.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || info.Size() > maxCompressed {
		return nil, errors.New("archive must be a readable regular file within 32 MiB")
	}
	f, e := os.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(info, after) || !after.Mode().IsRegular() {
		return nil, errors.New("archive changed before reading")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxCompressed+1))
	if e != nil || len(b) > maxCompressed {
		return nil, errors.New("archive unreadable or oversized")
	}
	return b, nil
}
func stage(dest string, entries map[string]releaseEntry, r releaseReport) error {
	if dest == "" {
		return errors.New("destination required")
	}
	// Reserve a new private directory; never replace any pre-existing path.
	if e := os.Mkdir(dest, 0700); e != nil {
		return errors.New("destination must be a new directory")
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dest)
		}
	}()
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		entry := entries[n]
		if clean, e := safeName(n, false); e != nil || clean != n || !allowedFile(n) {
			return errors.New("invalid staged entry")
		}
		p := filepath.Join(dest, filepath.FromSlash(n))
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			return e
		}
		mode := os.FileMode(0600)
		if entry.executable {
			mode = 0700
		}
		f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if e != nil {
			return e
		}
		_, e = f.Write(entry.data)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	// The marker is written last. A directory without it is not a staged release.
	marker := filepath.Join(dest, ".release-verified.json")
	f, e := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(append(b, '\n'))
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	ok = true
	return nil
}
func run(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("smartdns-release", flag.ContinueOnError)
	fs.SetOutput(errOut)
	archive := fs.String("archive", "", "server release .tar.gz")
	digest := fs.String("sha256", "", "trusted archive SHA-256 digest")
	commit := fs.String("commit", "", "expected full Git commit")
	arch := fs.String("arch", "", "amd64 or arm64")
	dest := fs.String("stage", "", "optional new private staging directory (no live deployment)")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *archive == "" || !lowerHex(*digest, 64) || !lowerHex(*commit, 40) || *arch != "amd64" && *arch != "arm64" {
		fmt.Fprintln(errOut, "Require -archive, -sha256, -commit and -arch amd64|arm64.")
		return 2
	}
	raw, e := readArchive(*archive)
	if e != nil {
		fmt.Fprintln(errOut, "Release rejected:", e)
		return 1
	}
	entries, r, e := verify(raw, *digest, *commit, *arch)
	if e != nil {
		fmt.Fprintln(errOut, "Release rejected:", e)
		return 1
	}
	if *dest != "" {
		if e = stage(*dest, entries, r); e != nil {
			fmt.Fprintln(errOut, "Staging failed:", e)
			return 1
		}
		fmt.Fprintln(out, "Verified candidate staged; no running service changed.")
	}
	if e = json.NewEncoder(out).Encode(r); e != nil {
		return 1
	}
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
