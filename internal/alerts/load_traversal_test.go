package alerts

import "testing"

func TestLoadRejectsTraversalIDs(t *testing.T) {
	for _, bad := range []string{"", "../secret", `..\secret`, "a/b", `a\b`, ".."} {
		if _, err := Load(bad); err == nil {
			t.Errorf("Load(%q) succeeded, want invalid alert id error", bad)
		}
	}
}
