// Package update finds, verifies and installs new ABA releases.
//
// Trust chain: a release's SHA256SUMS.txt must carry a valid ed25519
// signature (SHA256SUMS.txt.sig) from the release key whose public half is
// compiled into this binary. Only then is the exe's SHA-256 checked against
// the signed list. A compromised download host, a swapped release asset or a
// TLS-intercepting proxy can't get code installed without the private key.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
)

const (
	Repo      = "tariqaq/a-better-antivirus"
	userAgent = "aba-updater"
	maxExe    = 200 << 20
	maxSmall  = 1 << 20
)

// PublicKey verifies release signatures (base64 ed25519). The private half
// signs SHA256SUMS.txt in the release workflow.
var PublicKey = "RCxJWogwcIEe3Tk0jyWY13TUwc0U2ReZ81goyQ1ozjY="

// ReleasesAPI is where GitHub lists the releases, and API the newest
// published one (both overridable in tests).
var (
	ReleasesAPI = "https://api.github.com/repos/" + Repo + "/releases"
	API         = ReleasesAPI + "/latest"
)

var client = &http.Client{Timeout: 5 * time.Minute}

type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

type Release struct {
	Tag        string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	HTMLURL    string  `json:"html_url"`
	Assets     []Asset `json:"assets"`
}

func (r *Release) asset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}

// AssetName is the release file for this PC's operating system and
// architecture: aba_v1.2.3_windows_amd64.exe.
func AssetName(tag string) string {
	name := fmt.Sprintf("aba_%s_%s_%s", tag, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// AppAssetName is the desktop app's release file for this PC
// (aba-app_v1.2.3_windows_amd64.exe, aba-app_v1.2.3_linux_arm64), or ""
// where there is no app.
func AppAssetName(tag string) string {
	if !hasApp {
		return ""
	}
	name := fmt.Sprintf("aba-app_%s_%s_%s", tag, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// AppBeside is where Download puts the desktop app that goes with the
// downloaded exe: Apply installs them together.
func AppBeside(exe string) string { return strings.TrimSuffix(exe, ".exe") + ".app.exe" }

// Latest asks GitHub for the newest published release (GitHub's "Latest":
// never a pre-release). Find is what checks for updates.
func Latest(ctx context.Context) (*Release, error) {
	b, err := get(ctx, API, maxSmall)
	if err != nil {
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	var r Release
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("check for updates: %w", err)
	}
	if r.Tag == "" {
		return nil, errors.New("check for updates: no release found")
	}
	return &r, nil
}

// Newer reports whether release tag is newer than the running version
// (ParseVersion: vX.Y.Z or vX.Y.Z-beta.N, a beta before its release).
// Dev/CI builds and anything else never update.
func Newer(current, tag string) bool {
	c, ok1 := ParseVersion(current)
	t, ok2 := ParseVersion(tag)
	return ok1 && ok2 && t.Compare(c) > 0
}

// Updatable reports whether this build can update itself at all: a
// release or a beta.
func Updatable(current string) bool { _, ok := ParseVersion(current); return ok }

// Download fetches the release exe for this PC into dir, after verifying the
// signed checksum list. It returns the path of the verified file. The
// release's list of mining pools (minertrap.PoolsFileName), where this
// system's checksum list has one, comes with it, as checked as the exe, to
// PoolsBeside(the exe's path), and so does the desktop app (AppAssetName),
// to AppBeside, unless it was left out of this install on purpose: Apply
// installs them together.
//
// channel is the PC's update channel: Find chose r for it, and Download
// checks again (a beta only on the beta channel; never a draft, or a beta
// published as a release).
func Download(ctx context.Context, r *Release, dir, channel string) (string, error) {
	if err := Allowed(channel, r); err != nil {
		return "", err
	}
	name := AssetName(r.Tag)
	if _, ok := r.asset(name); !ok {
		return "", fmt.Errorf("release %s has no %s", r.Tag, name)
	}
	sums, err := signedSums(ctx, r)
	if err != nil {
		return "", err
	}
	body, err := fetchListed(ctx, r, sums, name, maxExe)
	if err != nil {
		return "", err
	}
	var pools, app []byte
	if _, err := lookup(sums, minertrap.PoolsFileName); err == nil { // a release with the list
		if pools, err = fetchListed(ctx, r, sums, minertrap.PoolsFileName, maxSmall); err != nil {
			return "", err
		}
	}
	if appName := AppAssetName(r.Tag); appName != "" && appWanted() {
		if _, err := lookup(sums, appName); err == nil { // a release with the app
			if app, err = fetchListed(ctx, r, sums, appName, maxExe); err != nil {
				return "", err
			}
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	out := filepath.Join(dir, "aba-"+r.Tag+".exe")
	if err := writeFile(out, body, 0o755); err != nil {
		return "", err
	}
	os.Remove(PoolsBeside(out))
	if pools != nil {
		if err := writeFile(PoolsBeside(out), pools, 0o644); err != nil {
			return "", err
		}
	}
	os.Remove(AppBeside(out))
	if app != nil {
		if err := writeFile(AppBeside(out), app, 0o755); err != nil {
			return "", err
		}
	}
	return out, nil
}

// PoolsBeside is where Download puts the list of mining pools that goes with
// the downloaded exe.
func PoolsBeside(exe string) string { return strings.TrimSuffix(exe, ".exe") + ".pools.txt" }

// Pools fetches the list of mining pools of release tag (the one this
// program came with), checked against the release's signed checksum list. It
// is how an install that doesn't have the file gets it: one updated by a
// version that had the list built in, or set up from the bare exe.
func Pools(ctx context.Context, tag string) ([]byte, error) {
	r, sums, err := published(ctx, tag)
	if err != nil {
		return nil, err
	}
	return fetchListed(ctx, r, sums, minertrap.PoolsFileName, maxSmall)
}

// published fetches release tag and its signed checksum list.
func published(ctx context.Context, tag string) (*Release, []byte, error) {
	if !Updatable(tag) {
		return nil, nil, fmt.Errorf("%s is not a published version", tag)
	}
	b, err := get(ctx, ReleasesAPI+"/tags/"+url.PathEscape(tag), maxSmall)
	if err != nil {
		return nil, nil, err
	}
	var r Release
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, nil, err
	}
	if r.Tag != tag || consistent(&r) != nil {
		return nil, nil, fmt.Errorf("no published release %s", tag)
	}
	sums, err := signedSums(ctx, &r)
	if err != nil {
		return nil, nil, err
	}
	return &r, sums, nil
}

// signedSums fetches the release's checksum list for this system, and
// returns it only if its signature is the release key's.
func signedSums(ctx context.Context, r *Release) ([]byte, error) {
	sumsA, ok1 := r.asset(sumsName)
	sigA, ok2 := r.asset(sumsName + ".sig")
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("release %s is not signed (no %s.sig)", r.Tag, sumsName)
	}
	sums, err := get(ctx, sumsA.URL, maxSmall)
	if err != nil {
		return nil, err
	}
	sig, err := get(ctx, sigA.URL, maxSmall)
	if err != nil {
		return nil, err
	}
	if err := VerifySignature(sums, sig); err != nil {
		return nil, err
	}
	return sums, nil
}

// fetchListed downloads one of the release's files and returns it only if
// its hash is the one in the signed list.
func fetchListed(ctx context.Context, r *Release, sums []byte, name string, limit int64) ([]byte, error) {
	want, err := lookup(sums, name)
	if err != nil {
		return nil, err
	}
	a, ok := r.asset(name)
	if !ok {
		return nil, fmt.Errorf("release %s has no %s", r.Tag, name)
	}
	body, err := get(ctx, a.URL, limit)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(body)
	if !strings.EqualFold(hex.EncodeToString(got[:]), want) {
		return nil, fmt.Errorf("%s: checksum mismatch, not installing", name)
	}
	return body, nil
}

// writeFile writes b to path all at once: a reader sees the old file or the
// new one, never half of it.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".part"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	os.Remove(path)
	return os.Rename(tmp, path)
}

// VerifySignature checks sig (base64 ed25519, optional trailing newline) over msg.
func VerifySignature(msg, sig []byte) error {
	pub, err := base64.StdEncoding.DecodeString(PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad built-in release key")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("release signature is malformed")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, raw) {
		return errors.New("release signature is INVALID: not installing")
	}
	return nil
}

// lookup finds name's hash in a sha256sum-style list ("<hex>  <name>").
func lookup(sums []byte, name string) (string, error) {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && len(f[0]) == 64 {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("%s is not in the signed checksum list", name)
}

func get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || !trustedHost(u.Host) {
		return nil, fmt.Errorf("refusing to download from %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json, application/octet-stream")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", u.Path, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: response too large", u.Path)
	}
	return b, nil
}

// TrustedHosts are where release metadata and assets may come from. GitHub
// redirects asset downloads to its CDN; the http client follows redirects,
// and the signature check is what actually decides trust.
var TrustedHosts = []string{"api.github.com", "github.com"}

func trustedHost(h string) bool {
	h = strings.ToLower(h)
	for _, t := range TrustedHosts {
		if h == t {
			return true
		}
	}
	return false
}
