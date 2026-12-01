package netrec

import (
	"testing"
	"time"
)

func TestZombieProcsTrimmedAndPruned(t *testing.T) {
	now := time.Now()
	r := New()
	r.now = func() time.Time { return now }

	// Insert more than maxProcs processes that never receive an exit event.
	for i := uint32(1); i <= maxProcs+50; i++ {
		r.Started(i, 0, now.Add(time.Duration(i)*time.Millisecond), "app.exe")
	}
	r.mu.Lock()
	got := r.nprocs
	r.mu.Unlock()
	if got > maxProcs {
		t.Fatalf("zombie procs grew past maxProcs: got %d, max %d", got, maxProcs)
	}

	// Advance clock past 24h and ensure silent zombie procs are evicted by Prune.
	now = now.Add(25 * time.Hour)
	r.Prune()
	r.mu.Lock()
	afterPrune := r.nprocs
	r.mu.Unlock()
	if afterPrune != 0 {
		t.Fatalf("Prune left %d stale zombie procs after 25h", afterPrune)
	}
}
