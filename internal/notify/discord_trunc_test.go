package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateRunes(t *testing.T) {
	long := strings.Repeat("é", 300)
	got := truncateRunes(long, 250)
	if utf8.RuneCountInString(got) != 250 {
		t.Fatalf("got %d runes, want 250", utf8.RuneCountInString(got))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("expected ellipsis suffix")
	}
	if truncateRunes("short", 250) != "short" {
		t.Fatalf("short string modified")
	}
}
