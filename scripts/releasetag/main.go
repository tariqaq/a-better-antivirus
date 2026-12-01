// Command releasetag guards the Release workflow (docs/beta.md).
//
// Before anything is built, it checks the tag is a release (vX.Y.Z) or a
// beta (vX.Y.Z-beta.N), the only versions the updater takes, and prints
// what the workflow needs, as lines for $GITHUB_ENV:
//
//	go run ./scripts/releasetag -tag v1.2.3-beta.1 >> $GITHUB_ENV
//
//	ABA_RELEASE_KIND=beta
//	GORELEASER_PREVIOUS_TAG=v1.2.2   (what the release notes count from)
//
// After publishing, it checks GitHub shows the release the way the
// updater needs it: a beta as a pre-release that isn't "Latest", a release
// as a release and (unless a newer one is out) "Latest".
//
//	gh api repos/<repo>/releases/tags/<tag> > rel.json
//	gh api repos/<repo>/releases/latest > latest.json
//	go run ./scripts/releasetag -tag <tag> -release rel.json -latest latest.json
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

func main() {
	tag := flag.String("tag", "", "the tag the workflow runs for")
	rel := flag.String("release", "", "after publishing: GitHub's JSON of the release")
	latest := flag.String("latest", "", "after publishing: GitHub's JSON of its \"Latest\" release")
	flag.Parse()
	var err error
	if *rel != "" || *latest != "" {
		err = checkPublished(*tag, *rel, *latest)
	} else {
		var out string
		if out, err = before(*tag, gitTags); err == nil {
			fmt.Print(out)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasetag:", err)
		os.Exit(1)
	}
}

// Kind is "stable" or "beta" for a tag the updater takes.
func Kind(tag string) (string, error) {
	v, ok := update.ParseVersion(tag)
	if !ok || !strings.HasPrefix(tag, "v") || strings.TrimSpace(tag) != tag {
		return "", fmt.Errorf("%q is not a release tag: use vX.Y.Z, vX.Y.Z-fork.N, or vX.Y.Z-beta.N (docs/beta.md)", tag)
	}
	if v.Beta > 0 {
		return update.Beta, nil
	}
	return update.Stable, nil
}

func before(tag string, tags func() ([]string, error)) (string, error) {
	kind, err := Kind(tag)
	if err != nil {
		return "", err
	}
	out := "ABA_RELEASE_KIND=" + kind + "\n"
	list, err := tags()
	if err != nil {
		return "", err
	}
	// Nothing older than the newest release: a beta of a version that's out
	// would reach nobody, and an older release would become "Latest".
	cur, _ := update.ParseVersion(tag)
	for _, t := range list {
		if v, ok := update.ParseVersion(t); ok && strings.HasPrefix(t, "v") && v.Beta == 0 && cur.Compare(v) < 0 {
			return "", fmt.Errorf("%s is older than the release %s: use the next version's number (docs/beta.md)", tag, t)
		}
	}
	if prev := Previous(tag, list); prev != "" {
		out += "GORELEASER_PREVIOUS_TAG=" + prev + "\n"
	}
	return out, nil
}

// Previous is the tag the release notes of tag count from: for a release,
// the release before it (its betas' changes are its own); for a beta, the
// newest release or beta before it. "" when there is none.
func Previous(tag string, tags []string) string {
	cur, ok := update.ParseVersion(tag)
	if !ok {
		return ""
	}
	best, bestV := "", update.Version{}
	for _, t := range tags {
		v, ok := update.ParseVersion(t)
		if !ok || !strings.HasPrefix(t, "v") || v.Compare(cur) >= 0 || cur.Beta == 0 && v.Beta > 0 {
			continue
		}
		if best == "" || v.Compare(bestV) > 0 {
			best, bestV = t, v
		}
	}
	return best
}

func gitTags() ([]string, error) {
	b, err := exec.Command("git", "tag", "--list", "v*").Output()
	if err != nil {
		return nil, fmt.Errorf("git tag: %w", err)
	}
	return strings.Fields(string(b)), nil
}

type ghRelease struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

func readRelease(path string) (ghRelease, error) {
	var r ghRelease
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

func checkPublished(tag, relPath, latestPath string) error {
	if relPath == "" || latestPath == "" {
		return errors.New("-release and -latest go together")
	}
	r, err := readRelease(relPath)
	if err != nil {
		return err
	}
	l, err := readRelease(latestPath)
	if err != nil {
		return err
	}
	return Published(tag, r, l)
}

// Published checks release r of tag, with GitHub's "Latest" l, is shown
// the way the updater needs.
func Published(tag string, r, l ghRelease) error {
	kind, err := Kind(tag)
	if err != nil {
		return err
	}
	switch {
	case r.Tag != tag:
		return fmt.Errorf("GitHub returned %q for %s", r.Tag, tag)
	case r.Draft:
		return fmt.Errorf("%s is still a draft", tag)
	case kind == update.Beta && !r.Prerelease:
		return fmt.Errorf("the beta %s is not marked as a pre-release: everyone would get it", tag)
	case kind == update.Beta && l.Tag == tag:
		return fmt.Errorf("the beta %s is GitHub's \"Latest\": the website and install scripts would hand it out", tag)
	case kind == update.Stable && r.Prerelease:
		return fmt.Errorf("the release %s is marked as a pre-release: only beta PCs would get it", tag)
	case !update.IsStable(l.Tag):
		return fmt.Errorf("GitHub's \"Latest\" is %q, not a release", l.Tag)
	case kind == update.Stable && update.Newer(l.Tag, tag):
		return fmt.Errorf("the release %s is out but GitHub's \"Latest\" is the older %s", tag, l.Tag)
	}
	return nil
}
