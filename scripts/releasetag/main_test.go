package main

import (
	"strings"
	"testing"
)

func TestKind(t *testing.T) {
	for tag, want := range map[string]string{"v0.11.0": "stable", "v0.11.0-fork.1": "stable", "v0.11.0-beta.1": "beta", "v1.0.0-beta.12": "beta"} {
		if got, err := Kind(tag); err != nil || got != want {
			t.Errorf("Kind(%q) = %q, %v", tag, got, err)
		}
	}
	// Anything else must not reach GoReleaser: it would publish a release
	// the updater never takes (or, before docs/beta.md, a "Latest").
	for _, tag := range []string{"0.11.0", "v0.11.0-rc1", "v0.11.0-beta", "v0.11.0-beta.0", "pre-0.8.0-1", "beta-0.11.0-1", "v0.11", " v0.11.0", "v0.11.0+x", "v0.11.0-beta.01", "v01.11.0", "v0.011.0"} {
		if _, err := Kind(tag); err == nil {
			t.Errorf("Kind(%q) accepted", tag)
		}
	}
}

func TestPrevious(t *testing.T) {
	tags := []string{"v0.10.1", "v0.10.2", "v0.11.0-beta.1", "v0.11.0-beta.2", "v0.11.0-rc1", "v0.10.10-beta.1", "v0.9.0", "v0.11.0", "v0.11.0-fork.1"}
	cases := map[string]string{
		"v0.11.0-beta.3": "v0.11.0-beta.2", // a beta: from the beta before it
		"v0.11.0-beta.1": "v0.10.10-beta.1",
		"v0.11.0":        "v0.10.2", // a release: from the release before it
		"v0.11.0-fork.1": "v0.11.0",
		"v0.11.0-fork.2": "v0.11.0-fork.1",
		"v0.10.2":        "v0.10.1",
		"v0.9.0":         "",
	}
	for tag, want := range cases {
		if got := Previous(tag, tags); got != want {
			t.Errorf("Previous(%s) = %q, want %q", tag, got, want)
		}
	}
}

func TestBefore(t *testing.T) {
	tags := func() ([]string, error) { return []string{"v0.10.2", "v0.11.0-beta.1"}, nil }
	out, err := before("v0.11.0-beta.2", tags)
	if err != nil || out != "ABA_RELEASE_KIND=beta\nGORELEASER_PREVIOUS_TAG=v0.11.0-beta.1\n" {
		t.Errorf("beta: %q %v", out, err)
	}
	out, err = before("v0.11.0", tags)
	if err != nil || out != "ABA_RELEASE_KIND=stable\nGORELEASER_PREVIOUS_TAG=v0.10.2\n" {
		t.Errorf("release: %q %v", out, err)
	}
	if _, err := before("v0.11.0-rc1", tags); err == nil {
		t.Error("an -rc tag got through")
	}
	// Older than a release that's out: a beta nobody would take, or a
	// release that would push the newer one off "Latest".
	for _, tag := range []string{"v0.10.2-beta.1", "v0.10.1", "v0.9.9-beta.3"} {
		if _, err := before(tag, tags); err == nil || !strings.Contains(err.Error(), "older than the release v0.10.2") {
			t.Errorf("%s: %v", tag, err)
		}
	}
	// The workflow run again for the same tag is fine.
	if _, err := before("v0.10.2", tags); err != nil {
		t.Errorf("re-run: %v", err)
	}
}

func TestPublished(t *testing.T) {
	stable := ghRelease{Tag: "v0.10.2"}
	cases := []struct {
		tag    string
		r, l   ghRelease
		reject string
	}{
		{"v0.11.0-beta.1", ghRelease{Tag: "v0.11.0-beta.1", Prerelease: true}, stable, ""},
		{"v0.11.0-beta.1", ghRelease{Tag: "v0.11.0-beta.1"}, stable, "not marked as a pre-release"},
		{"v0.11.0-beta.1", ghRelease{Tag: "v0.11.0-beta.1", Prerelease: true}, ghRelease{Tag: "v0.11.0-beta.1", Prerelease: true}, "Latest"},
		{"v0.11.0-beta.1", ghRelease{Tag: "v0.11.0-beta.1", Prerelease: true, Draft: true}, stable, "draft"},
		{"v0.11.0", ghRelease{Tag: "v0.11.0"}, ghRelease{Tag: "v0.11.0"}, ""},
		{"v0.11.0-fork.1", ghRelease{Tag: "v0.11.0-fork.1"}, ghRelease{Tag: "v0.11.0-fork.1"}, ""},
		{"v0.11.0-fork.1", ghRelease{Tag: "v0.11.0-fork.1", Prerelease: true}, stable, "marked as a pre-release"},
		{"v0.11.0", ghRelease{Tag: "v0.11.0"}, ghRelease{Tag: "v0.11.1"}, ""}, // a re-run after a newer release
		{"v0.11.0", ghRelease{Tag: "v0.11.0", Prerelease: true}, stable, "marked as a pre-release"},
		{"v0.11.0", ghRelease{Tag: "v0.11.0"}, stable, "older"},
		{"v0.11.0", ghRelease{Tag: "v0.11.0"}, ghRelease{Tag: "v0.12.0-beta.1"}, "not a release"},
	}
	for _, c := range cases {
		err := Published(c.tag, c.r, c.l)
		switch {
		case c.reject == "" && err != nil:
			t.Errorf("%s %+v / latest %s: %v", c.tag, c.r, c.l.Tag, err)
		case c.reject != "" && (err == nil || !strings.Contains(err.Error(), c.reject)):
			t.Errorf("%s %+v / latest %s: %v, want %q", c.tag, c.r, c.l.Tag, err, c.reject)
		}
	}
}
