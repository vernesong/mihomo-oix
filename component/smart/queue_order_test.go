package smart

import (
	"encoding/json"
	"slices"
	"testing"
)

// An older batch saved after a newer one for the same key must not overwrite the newer value.
func TestSaveBatchOutOfOrderKeepsNewerValue(t *testing.T) {
	for _, tc := range []struct {
		name       string
		newerFirst bool
	}{
		{name: "newerFirst", newerFirst: true},
		{name: "olderFirst", newerFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)

			s.AppendToGlobalQueue(saveStatsOp("Proxy", "example.com", "HK", 1.0))
			older := opQueue.drain(true)

			s.AppendToGlobalQueue(saveStatsOp("Proxy", "example.com", "HK", 2.5))
			newer := opQueue.drain(true)

			if tc.newerFirst {
				s.saveBatch(newer)
				s.saveBatch(older)
			} else {
				s.saveBatch(older)
				s.saveBatch(newer)
			}

			key := FormatDBKey(KeyTypeStats, "config", "Proxy", "example.com", "HK")
			raw, err := s.DBViewGetItem(key)
			if err != nil {
				t.Fatalf("DBViewGetItem(%q) = %v", key, err)
			}
			var got StatsRecord
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("unmarshal stats: %v", err)
			}
			if got.Weights[WeightTypeTCP] != 2.5 {
				t.Fatalf("database weight = %v, want 2.5", got.Weights[WeightTypeTCP])
			}
			if len(opQueue.saving) != 0 {
				t.Fatalf("%d operations left in saving map", len(opQueue.saving))
			}
		})
	}
}

// A group flushed while a batch with its data is in flight must not be written back
// when that batch saves, nor remain visible through GetSubBytesByPath.
func TestFlushByGroupDropsInFlightBatch(t *testing.T) {
	s := newTestStore(t)

	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "old.example.com", "HK", 1.0),
		saveStatsOp("Other", "keep.example.com", "SG", 1.0),
	)
	s.FlushQueue(true)

	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "inflight.example.com", "HK", 2.0),
		saveStatsOp("Other", "inflight-keep.example.com", "SG", 2.0),
	)
	inFlight := opQueue.drain(true)

	// Keep a queued op for another group so FlushByGroup's cache flush exercises FlushQueue.
	s.AppendToGlobalQueue(saveStatsOp("Other", "queued-keep.example.com", "SG", 3.0))

	if err := s.FlushByGroup("Proxy", "config"); err != nil {
		t.Fatalf("FlushByGroup: %v", err)
	}

	prefix := FormatDBKey(KeyTypeStats, "config", "Proxy")
	if got, err := s.GetSubBytesByPath(prefix); err != nil || len(got) != 0 {
		t.Fatalf("before saveBatch: GetSubBytesByPath(%q) = %v, %v; want empty", prefix, got, err)
	}

	s.saveBatch(inFlight)

	if got, err := s.GetSubBytesByPath(prefix); err != nil || len(got) != 0 {
		t.Fatalf("after saveBatch: GetSubBytesByPath(%q) = %v, %v; want empty", prefix, got, err)
	}
	wantKeys := []string{
		FormatDBKey(KeyTypeStats, "config", "Other", "inflight-keep.example.com", "SG"),
		FormatDBKey(KeyTypeStats, "config", "Other", "keep.example.com", "SG"),
		FormatDBKey(KeyTypeStats, "config", "Other", "queued-keep.example.com", "SG"),
	}
	slices.Sort(wantKeys)
	if keys := storedKeys(t, s); !slices.Equal(keys, wantKeys) {
		t.Fatalf("storedKeys = %v, want %v", keys, wantKeys)
	}
	if len(opQueue.saving) != 0 {
		t.Fatalf("%d operations left in saving map", len(opQueue.saving))
	}
}

// RemoveNodesData drops a removed node's in-flight operations so a pending batch
// cannot write the node's data back after deletion.
func TestRemoveNodesDataDropsInFlightBatch(t *testing.T) {
	s := newTestStore(t)

	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "example.com", "dead", 1.0),
		saveStatsOp("Proxy", "example.com", "live", 1.5),
	)
	inFlight := opQueue.drain(true)

	if err := s.RemoveNodesData("Proxy", "config", 5, []string{"dead"}); err != nil {
		t.Fatalf("RemoveNodesData: %v", err)
	}

	s.saveBatch(inFlight)

	stats, err := s.GetStatsForTarget("Proxy", "config", "example.com", "")
	if err != nil {
		t.Fatalf("GetStatsForTarget: %v", err)
	}
	if _, found := stats["dead"]; found {
		t.Fatalf("removed node returned after in-flight batch saved: %v", stats)
	}
	if _, found := stats["live"]; !found {
		t.Fatalf("surviving node missing: %v", stats)
	}
}

// GetSubBytesByPath sees both in-flight and queued operations under its prefix,
// lets a queued operation override an in-flight one for the same key, and ignores
// operations outside the prefix.
func TestGetSubBytesByPathPrefixSnapshot(t *testing.T) {
	s := newTestStore(t)

	nodeData, _ := json.Marshal(&NodeState{Name: "HK", BlockedUntil: 10})

	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "inflight.example.com", "HK", 1.0),
		saveStatsOp("Proxy", "override.example.com", "HK", 1.0),
		saveStatsOp("Proxy", "deleted.example.com", "HK", 1.0),
		saveStatsOp("Proxy-US", "other.example.com", "US", 1.0),
		StoreOperation{Type: OpSaveNodeState, Group: "Proxy", Config: "config", Node: "HK", Data: nodeData},
	)
	_ = opQueue.drain(true)

	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "queued.example.com", "JP", 2.0),
		saveStatsOp("Proxy", "override.example.com", "HK", 3.0),
		StoreOperation{Type: OpDeleteData, KeyType: KeyTypeStats, Group: "Proxy", Config: "config", Target: "deleted.example.com", Node: "HK"},
		saveStatsOp("Proxy-US", "other-queued.example.com", "US", 2.0),
	)

	prefix := FormatDBKey(KeyTypeStats, "config", "Proxy")

	ops := opQueue.snapshotPrefix(prefix)
	for i := range ops {
		if !underPrefix(ops[i].opKey(), prefix) {
			t.Fatalf("snapshotPrefix(%q) returned unrelated key %q", prefix, ops[i].opKey())
		}
	}
	if len(ops) != 6 {
		t.Fatalf("snapshotPrefix(%q) returned %d ops, want 6", prefix, len(ops))
	}

	got, err := s.GetSubBytesByPath(prefix)
	if err != nil {
		t.Fatalf("GetSubBytesByPath: %v", err)
	}

	kInFlight := FormatDBKey(KeyTypeStats, "config", "Proxy", "inflight.example.com", "HK")
	kQueued := FormatDBKey(KeyTypeStats, "config", "Proxy", "queued.example.com", "JP")
	kOverride := FormatDBKey(KeyTypeStats, "config", "Proxy", "override.example.com", "HK")
	kDeleted := FormatDBKey(KeyTypeStats, "config", "Proxy", "deleted.example.com", "HK")

	if len(got) != 3 {
		t.Fatalf("GetSubBytesByPath(%q) returned %d entries (%v), want 3", prefix, len(got), got)
	}
	if _, ok := got[kInFlight]; !ok {
		t.Fatalf("missing in-flight key %q", kInFlight)
	}
	if _, ok := got[kQueued]; !ok {
		t.Fatalf("missing queued key %q", kQueued)
	}
	if _, ok := got[kDeleted]; ok {
		t.Fatalf("queued delete did not hide in-flight key %q", kDeleted)
	}
	var rec StatsRecord
	if err := json.Unmarshal(got[kOverride], &rec); err != nil || rec.Weights[WeightTypeTCP] != 3.0 {
		t.Fatalf("override key weight = %v (err=%v), want 3.0", rec.Weights[WeightTypeTCP], err)
	}

	leafGot, err := s.GetSubBytesByPath(kOverride)
	if err != nil || len(leafGot) != 1 {
		t.Fatalf("leaf GetSubBytesByPath(%q) = %v, %v; want 1 entry", kOverride, leafGot, err)
	}
	var leafRec StatsRecord
	if err := json.Unmarshal(leafGot[kOverride], &leafRec); err != nil || leafRec.Weights[WeightTypeTCP] != 3.0 {
		t.Fatalf("leaf override weight = %v (err=%v), want 3.0", leafRec.Weights[WeightTypeTCP], err)
	}
}

// RunPrefetch computes prefetch rankings from a single read of the group's stats,
// and GetActiveTargets still returns active targets on its own.
func TestRunPrefetchComputesBestNodes(t *testing.T) {
	s := newTestStore(t)

	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "example.com", "HK", 2.0),
		saveStatsOp("Proxy", "example.com", "SG", 1.0),
	)
	s.FlushQueue(true)

	if targets := s.GetActiveTargets("Proxy", "config", 10); len(targets) != 1 || targets[0].Target != "example.com" {
		t.Fatalf("GetActiveTargets = %v, want [example.com]", targets)
	}

	count := s.RunPrefetch("Proxy", "config", map[string]bool{"HK": true, "SG": true})
	if count != 1 {
		t.Fatalf("RunPrefetch = %d, want 1", count)
	}
	nodes, _ := s.GetPrefetchResult("Proxy", "config", "example.com", false)
	if !slices.Equal(nodes, []string{"HK", "SG"}) {
		t.Fatalf("GetPrefetchResult = %v, want [HK SG]", nodes)
	}
}
