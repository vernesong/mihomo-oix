package smart

import (
	"fmt"
	"testing"
	"time"
)

// An expired pin whose refresh found nothing better is kept for another period, so the
// next connections use it without starting the same lookup again; a fresh pin is left
// alone.
func TestRenewUnwrapResultExtendsOnlyExpiredPins(t *testing.T) {
	InitCache()
	store := &Store{}
	const group, config = "renew-group", "renew-config"

	expired := FormatDBKey(config, group, "expired.example.com")
	unwrapCache.SetWithExpire(expired, UnwrapMap{Proxies: []string{"node-a"}}, time.Now().Add(-time.Minute))
	if _, stale := store.GetUnwrapResult(group, config, "expired.example.com"); !stale {
		t.Fatal("the pin is not reported expired")
	}
	store.RenewUnwrapResult(group, config, "expired.example.com")
	names, stale := store.GetUnwrapResult(group, config, "expired.example.com")
	if stale || len(names) != 1 || names[0] != "node-a" {
		t.Fatalf("after renewing: %v expired=%v, want [node-a] and not expired", names, stale)
	}

	fresh := FormatDBKey(config, group, "fresh.example.com")
	until := time.Now().Add(time.Minute)
	unwrapCache.SetWithExpire(fresh, UnwrapMap{Proxies: []string{"node-b"}}, until)
	store.RenewUnwrapResult(group, config, "fresh.example.com")
	if _, expiry, _ := unwrapCache.GetWithExpire(fresh); expiry.Unix() != until.Unix() { // kept in seconds
		t.Fatalf("a fresh pin was renewed: expiry %v, want %v", expiry, until)
	}

	store.RenewUnwrapResult(group, config, "absent.example.com")
	if names, _ := store.GetUnwrapResult(group, config, "absent.example.com"); names != nil {
		t.Fatalf("renewing created a pin: %v", names)
	}
}

// A target a single node once found unanswerable must not hold its place for good: with
// the map full of such day-old entries, a new target two nodes agree on is still muted.
func TestExitWitnessesMakeRoomForNewTargets(t *testing.T) {
	var s ExitState
	start := time.Now()
	for i := range targetLabelMaxEntries {
		s.NoteTargetUnanswerable(fmt.Sprintf("*.site%d.example.com", i), "node-a", start)
	}

	later := start.Add(24 * time.Hour)
	s.NoteTargetUnanswerable("*.fresh.example.com", "node-a", later)
	s.NoteTargetUnanswerable("*.fresh.example.com", "node-b", later)
	if s.targetDue("*.fresh.example.com", "node-c", exitRegionTTL, exitProbeRetryGap, later) {
		t.Fatal("the target two nodes found unanswerable is still probed")
	}

	// recent single witnesses are kept: the map stays full, a new target waits
	recent := start.Add(time.Minute)
	var full ExitState
	for i := range targetLabelMaxEntries {
		full.NoteTargetUnanswerable(fmt.Sprintf("*.site%d.example.com", i), "node-a", start)
	}
	full.NoteTargetUnanswerable("*.new.example.com", "node-a", recent)
	if len(full.witnesses) != targetLabelMaxEntries {
		t.Fatalf("recent witnesses were dropped: %d entries", len(full.witnesses))
	}
}
