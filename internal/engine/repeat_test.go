package engine

import (
	"fmt"
	"testing"
	"time"
)

func TestRepeatPrunesAndCapsSeen(t *testing.T) {
	e := New(nil, 1)
	now := time.Now()
	for i := 0; i < maxSeenEntries+200; i++ {
		if e.repeat(fmt.Sprintf(`C:\app\prog%d.exe`, i), "bait-1", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("unexpected repeat on first sight %d", i)
		}
	}
	e.mu.Lock()
	n := len(e.seen)
	e.mu.Unlock()
	if n > maxSeenEntries {
		t.Fatalf("e.seen grew past cap: got %d, max %d", n, maxSeenEntries)
	}
}
