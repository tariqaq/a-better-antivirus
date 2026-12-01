package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
)

func TestParseVersion(t *testing.T) {
	good := map[string]Version{
		"v0.11.0":         {Core: [3]int{0, 11, 0}},
		" v1.2.3 ":        {Core: [3]int{1, 2, 3}},
		"v0.11.0-beta.1":  {Core: [3]int{0, 11, 0}, Beta: 1},
		"v0.11.0-beta.12": {Core: [3]int{0, 11, 0}, Beta: 12},
		"v0.11.0-fork.1":  {Core: [3]int{0, 11, 0}, Fork: 1},
		"v0.11.0-fork.12": {Core: [3]int{0, 11, 0}, Fork: 12},
	}
	for s, want := range good {
		if got, ok := ParseVersion(s); !ok || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %v", s, got, ok, want)
		}
	}
	for _, s := range []string{"", "dev", "ci-abc123", "v1.2", "v1.2.3.4", "v1.2.3-rc1", "v1.2.3-beta", "v1.2.3-beta.0",
		"v1.2.3-beta.x", "v1.2.3-beta.1.2", "v1.2.3-BETA.1", "v1.2.3-beta.-1", "v1.2.3+meta", "v-1.2.3", "v1.+2.3",
		"v1.2.3-fork", "v1.2.3-fork.0", "v1.2.3-fork.01", "v1.2.3-fork.x", "v1.2.3-FORK.1",
		"pre-0.8.0-1", "beta-0.11.0-1", "v1.2.3-beta.1-beta.2", "v9999999.0.0",
		"0.11.0", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.3-beta.01", "V1.2.3"} {
		if v, ok := ParseVersion(s); ok {
			t.Errorf("ParseVersion(%q) = %v, want refused", s, v)
		}
	}
}

func TestVersionOrder(t *testing.T) {
	// Oldest first: the order every pair must agree with.
	order := []string{"v0.9.9", "v0.10.0-beta.1", "v0.10.0-beta.2", "v0.10.0-beta.10", "v0.10.0", "v0.10.1-beta.1",
		"v0.10.1", "v0.11.0-beta.1", "v0.11.0", "v0.11.0-fork.1", "v0.11.0-fork.2", "v0.11.0-fork.10", "v1.0.0-beta.3", "v1.0.0"}
	for i, a := range order {
		for j, b := range order {
			va, _ := ParseVersion(a)
			vb, _ := ParseVersion(b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := va.Compare(vb); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", a, b, got, want)
			}
			if got := Newer(a, b); got != (j > i) {
				t.Errorf("Newer(%s, %s) = %v", a, b, got)
			}
		}
	}
}

func TestBetaUpdates(t *testing.T) {
	cases := []struct {
		cur, tag string
		want     bool
		why      string
	}{
		{"v0.10.2", "v0.11.0-beta.1", true, "a release PC on beta takes the next beta"},
		{"v0.11.0-beta.1", "v0.11.0-beta.2", true, "the next beta"},
		{"v0.11.0-beta.2", "v0.11.0", true, "the release after its betas: never stuck on a beta"},
		{"v0.11.0-beta.2", "v0.11.1", true, "a later release"},
		{"v0.11.0", "v0.11.0-beta.2", false, "never back to a beta of the release it runs"},
		{"v0.11.0-beta.2", "v0.11.0-beta.1", false, "never downgrade"},
		{"v0.11.0-beta.2", "v0.10.2", false, "switched back to stable: waits for a release >= the beta"},
		{"v0.11.0-beta.1", "v0.11.0-rc1", false, "only beta pre-releases"},
		{"dev", "v0.11.0-beta.1", false, "dev builds never update"},
	}
	for _, c := range cases {
		if got := Newer(c.cur, c.tag); got != c.want {
			t.Errorf("Newer(%s, %s) = %v: %s", c.cur, c.tag, got, c.why)
		}
	}
	if !Updatable("v0.11.0-beta.3") || Updatable("pre-0.8.0-1") || Updatable("v0.11.0-rc1") {
		t.Error("Updatable: a beta updates itself; other pre-release names don't")
	}
}

func TestChannel(t *testing.T) {
	for in, want := range map[string]string{"": Stable, "stable": Stable, "beta": Beta, "Beta": Beta, " beta ": Beta, "nightly": Stable} {
		if got := Channel(in); got != want {
			t.Errorf("Channel(%q) = %q, want %q", in, got, want)
		}
	}
}

// withFiles gives r this system's program and the signed checksum list,
// as a fully published release has.
func withFiles(r Release) Release {
	r.Assets = append(r.Assets, Asset{Name: AssetName(r.Tag)}, Asset{Name: sumsName}, Asset{Name: sumsName + ".sig"})
	return r
}

// loadListing reads the fixture, every entry with this system's files.
func loadListing(t *testing.T) []Release {
	t.Helper()
	b, err := os.ReadFile("testdata/releases.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []Release
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	for i := range list {
		list[i] = withFiles(list[i])
	}
	return list
}

func TestNewestPerChannel(t *testing.T) {
	list := loadListing(t)
	// The fixture holds a draft, a beta published as a release, a release
	// left as a pre-release, an -rc and an old pre-... tag: none is taken.
	if r := Newest(Beta, list); r == nil || r.Tag != "v0.11.0-beta.10" {
		t.Errorf("beta: %v", r)
	}
	if r := Newest(Stable, list); r == nil || r.Tag != "v0.10.2" {
		t.Errorf("stable: %v", r)
	}
	// The release ships: beta PCs move to it.
	shipped := append([]Release{withFiles(Release{Tag: "v0.11.0"})}, list...)
	if r := Newest(Beta, shipped); r == nil || r.Tag != "v0.11.0" {
		t.Errorf("beta after the release: %v", r)
	}
	if Newest(Beta, nil) != nil || Newest(Beta, []Release{withFiles(Release{Tag: "v1.0.0", Draft: true})}) != nil {
		t.Error("something out of nothing")
	}
	// The newest beta without this system's files (made without them, or
	// still being published): the next one that has them.
	partial := append([]Release{{Tag: "v0.11.0-beta.11", Prerelease: true, Assets: []Asset{{Name: sumsName}, {Name: sumsName + ".sig"}}}}, list...)
	if r := Newest(Beta, partial); r == nil || r.Tag != "v0.11.0-beta.10" {
		t.Errorf("beta without this system's files: %v", r)
	}
	unsigned := append([]Release{{Tag: "v0.11.0-beta.11", Prerelease: true, Assets: []Asset{{Name: AssetName("v0.11.0-beta.11")}, {Name: sumsName}}}}, list...)
	if r := Newest(Beta, unsigned); r == nil || r.Tag != "v0.11.0-beta.10" {
		t.Errorf("beta without a signature: %v", r)
	}
}

// GitHub lists every file of every release: with apps for three systems
// that's about 60 KB a release, over a megabyte for 20 of them.
func TestFindReadsABigList(t *testing.T) {
	var list []Release
	for i := 20; i > 0; i-- {
		r := withFiles(Release{Tag: fmt.Sprintf("v0.%d.0", i+10)})
		if i == 20 {
			r = withFiles(Release{Tag: "v0.30.0-beta.1", Prerelease: true})
		}
		for j := 0; j < 120; j++ {
			r.Assets = append(r.Assets, Asset{Name: fmt.Sprintf("aba-app_%s_other_%03d", r.Tag, j),
				URL: "https://github.com/vulnix0x4/a-better-antivirus/releases/download/" + r.Tag + "/" + strings.Repeat("x", 400), Size: 15 << 20})
		}
		list = append(list, r)
	}
	b, _ := json.Marshal(list)
	if len(b) < 1<<20 || len(b) > maxList {
		t.Fatalf("the list is %d bytes; want over 1 MiB and under maxList", len(b))
	}
	serveListing(t, list, Release{Tag: "v0.30.0"})
	if r, err := Find(context.Background(), Beta); err != nil || r.Tag != "v0.30.0-beta.1" {
		t.Errorf("beta: %v %v", r, err)
	}
}

func TestConsistent(t *testing.T) {
	cases := []struct {
		r  Release
		ok bool
	}{
		{Release{Tag: "v1.0.0"}, true},
		{Release{Tag: "v1.0.0-fork.1"}, true},
		{Release{Tag: "v1.0.0-fork.1", Prerelease: true}, false},
		{Release{Tag: "v1.0.0-beta.1", Prerelease: true}, true},
		{Release{Tag: "v1.0.0", Prerelease: true}, false},
		{Release{Tag: "v1.0.0-beta.1"}, false},
		{Release{Tag: "v1.0.0", Draft: true}, false},
		{Release{Tag: "v1.0.0-rc1", Prerelease: true}, false},
		{Release{Tag: "pre-0.8.0-1", Prerelease: true}, false},
	}
	for _, c := range cases {
		if err := consistent(&c.r); (err == nil) != c.ok {
			t.Errorf("consistent(%+v) = %v", c.r, err)
		}
	}
}

// serveListing answers like GitHub's releases list and its "Latest".
func serveListing(t *testing.T, list []Release, latest Release) {
	t.Helper()
	oldAPI, oldRel, oldHosts, oldClient := API, ReleasesAPI, TrustedHosts, client
	t.Cleanup(func() { API, ReleasesAPI, TrustedHosts, client = oldAPI, oldRel, oldHosts, oldClient })
	mux := http.NewServeMux()
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("per_page") != strconv.Itoa(listPage) {
			http.Error(w, "unexpected page size", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(latest) })
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	ReleasesAPI, API = srv.URL+"/releases", srv.URL+"/releases/latest"
	TrustedHosts = []string{strings.TrimPrefix(srv.URL, "https://")}
	client = srv.Client()
}

func TestFind(t *testing.T) {
	list := loadListing(t)
	serveListing(t, list, Release{Tag: "v0.10.2"})
	ctx := context.Background()
	if r, err := Find(ctx, Stable); err != nil || r.Tag != "v0.10.2" {
		t.Errorf("stable: %v %v", r, err)
	}
	if r, err := Find(ctx, ""); err != nil || r.Tag != "v0.10.2" {
		t.Errorf("no channel set: %v %v", r, err)
	}
	if r, err := Find(ctx, Beta); err != nil || r.Tag != "v0.11.0-beta.10" {
		t.Errorf("beta: %v %v", r, err)
	}
	// GitHub's "Latest" is a beta by mistake: stable PCs take nothing.
	serveListing(t, list, Release{Tag: "v0.11.0-beta.10", Prerelease: true})
	if r, err := Find(ctx, Stable); err == nil {
		t.Errorf("stable took %s", r.Tag)
	}
	serveListing(t, list, Release{Tag: "v0.99.0-beta.1"})
	if r, err := Find(ctx, Stable); err == nil {
		t.Errorf("stable took %s", r.Tag)
	}
	// Nothing a beta PC may take.
	serveListing(t, []Release{withFiles(Release{Tag: "v1.0.0-rc1", Prerelease: true})}, Release{})
	if _, err := Find(ctx, Beta); err == nil {
		t.Error("beta found something in a list with nothing to take")
	}
}

// A beta is fetched and checked exactly like a release: the signed
// checksum list, then each file's hash.
func TestDownloadBeta(t *testing.T) {
	const tag = "v0.11.0-beta.1"
	exe := AssetName(tag)
	list := []byte("pool.example.org\n")
	_, rel := fakeRelease(t, tag, true, map[string][]byte{exe: []byte("beta program"), minertrap.PoolsFileName: list}, "")
	out, err := Download(context.Background(), rel, t.TempDir(), Beta)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "beta program" {
		t.Errorf("exe: %q", b)
	}
	// What a beta install fetches of its own release (KeepApp, the pool list).
	if got, err := Pools(context.Background(), tag); err != nil || string(got) != string(list) {
		t.Errorf("Pools of a beta: %q %v", got, err)
	}
	// Not on a stable PC, whatever offered it.
	if _, err := Download(context.Background(), rel, t.TempDir(), Stable); err == nil || !strings.Contains(err.Error(), "stable channel") {
		t.Errorf("a stable PC took a beta: %v", err)
	}
	// The same release not marked as a pre-release: nobody takes it.
	rel.Prerelease = false
	if _, err := Download(context.Background(), rel, t.TempDir(), Beta); err == nil || !strings.Contains(err.Error(), "pre-release") {
		t.Errorf("a beta published as a release was taken: %v", err)
	}
}

func TestDownloadBetaRefusesBadSignatureOrHash(t *testing.T) {
	const tag = "v0.11.0-beta.1"
	exe := AssetName(tag)
	for _, tamper := range []string{sumsName, sumsName + ".sig", exe} {
		_, rel := fakeRelease(t, tag, true, map[string][]byte{exe: []byte("beta program")}, tamper)
		dir := t.TempDir()
		_, err := Download(context.Background(), rel, dir, Beta)
		if err == nil {
			t.Errorf("tampered %s: installed", tamper)
			continue
		}
		if !slices.ContainsFunc([]string{"INVALID", "malformed", "checksum mismatch"}, func(s string) bool { return strings.Contains(err.Error(), s) }) {
			t.Errorf("tampered %s: %v", tamper, err)
		}
		if files, _ := os.ReadDir(dir); len(files) != 0 {
			t.Errorf("tampered %s: left %d files", tamper, len(files))
		}
	}
}
