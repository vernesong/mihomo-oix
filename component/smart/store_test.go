package smart

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/bbolt"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	bdb, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o666, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := bdb.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucketSmartStats)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s := NewStore(bdb)
	clearCaches := func() {
		targetCache.Clear()
		unwrapCache.Clear()
		recordCache.Clear()
		dbResultCache.Clear()
		blockedNodesCache.Clear()
		hostStatusCache.Clear()
	}
	clearCaches()
	t.Cleanup(func() {
		opQueue.reset()
		clearCaches()
		db = nil
		_ = bdb.Close()
	})
	return s
}

func saveStatsOp(group, target, node string, weight float64) StoreOperation {
	data, _ := json.Marshal(&StatsRecord{Success: 10, LastUsed: time.Now().Unix(), Weights: map[string]float64{WeightTypeTCP: weight}})
	return StoreOperation{Type: OpSaveStats, Group: group, Config: "config", Target: target, Node: node, Data: data}
}

func storedKeys(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.DBViewPrefixScan("smart", -1)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func TestFormatDBKeyEscapesSeparators(t *testing.T) {
	if got := FormatDBKey(KeyTypeStats, "config", "Proxy", "example.com", "HK 01"); got != "smart/stats/config/Proxy/example.com/HK 01" {
		t.Fatalf("a plain key changed its stored form: %q", got)
	}
	for _, name := range []string{"IPCIDR [91.108.4.0/22]", "HK 01 | IEPL/BGP", "100%/x", "%2F", "/", "%"} {
		key := FormatDBKey(KeyTypeNode, "config", "Proxy", name)
		if got := keyLeaf(key); got != name {
			t.Fatalf("%q is stored as %q and read back as %q", name, key, got)
		}
		if countByte(key, '/') != 4 {
			t.Fatalf("%q produced a key with extra parts: %q", name, key)
		}
	}
}

func countByte(s string, b byte) (n int) {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			n++
		}
	}
	return n
}

// Names containing '/' are read back whole, whether still queued or already saved.
func TestStoreNamesContainingSeparators(t *testing.T) {
	const target, node = "IPCIDR [91.108.4.0/22]", "HK 01 | IEPL/BGP"
	for _, flushed := range []bool{false, true} {
		t.Run(fmt.Sprintf("flushed=%v", flushed), func(t *testing.T) {
			s := newTestStore(t)
			s.AppendToGlobalQueue(saveStatsOp("Proxy", target, node, 1.5), saveStatsOp("Proxy", target, "SG", 1.2))
			if flushed {
				s.FlushQueue(true)
			}

			all, err := s.GetAllStats("Proxy", "config")
			if err != nil || len(all) != 1 || len(all[target]) != 2 || all[target][node] == nil {
				t.Fatalf("GetAllStats = %v, %v; want target %q with node %q", all, err, target, node)
			}
			names, _, err := s.GetBestProxyForTarget("Proxy", "config", target, false)
			if err != nil || !slices.Equal(names, []string{node, "SG"}) {
				t.Fatalf("GetBestProxyForTarget = %v, %v", names, err)
			}
			nodes, err := s.GetAllNodesForGroup("Proxy", "config")
			slices.Sort(nodes)
			if err != nil || !slices.Equal(nodes, []string{node, "SG"}) {
				t.Fatalf("GetAllNodesForGroup = %v, %v", nodes, err)
			}
		})
	}
}

// The prefix of one name must not cover a longer name that starts like it.
func TestStorePrefixesStopAtNameBoundaries(t *testing.T) {
	s := newTestStore(t)
	s.AppendToGlobalQueue(
		saveStatsOp("Proxy", "*.google.com", "US", 1),
		saveStatsOp("Proxy", "*.google.com.hk", "HK", 1),
		saveStatsOp("Proxy-US", "*.google.com", "US2", 1),
	)
	s.FlushQueue(true)

	if stats, _ := s.GetStatsForTarget("Proxy", "config", "*.google.com", ""); len(stats) != 1 || stats["US"] == nil {
		t.Fatalf("GetStatsForTarget(*.google.com) = %v, want only US", stats)
	}
	if all, _ := s.GetAllStats("Proxy", "config"); len(all) != 2 || all["*.google.com"]["US2"] != nil {
		t.Fatalf("GetAllStats(Proxy) = %v, it must not see Proxy-US", all)
	}
	if err := s.FlushByGroup("Proxy", "config"); err != nil {
		t.Fatal(err)
	}
	if keys := storedKeys(t, s); !slices.Equal(keys, []string{"smart/stats/config/Proxy-US/*.google.com/US2"}) {
		t.Fatalf("after FlushByGroup(Proxy) the store holds %v", keys)
	}
}

// Deleting a range used to skip every record after a deleted one.
func TestStoreFlushByGroupRemovesEveryRecord(t *testing.T) {
	s := newTestStore(t)
	for i := range 32 {
		s.AppendToGlobalQueue(saveStatsOp("Proxy", fmt.Sprintf("site%02d.example.com", i), "node", 1))
	}
	s.FlushQueue(true)
	if err := s.FlushByGroup("Proxy", "config"); err != nil {
		t.Fatal(err)
	}
	if keys := storedKeys(t, s); len(keys) != 0 {
		t.Fatalf("%d records survived FlushByGroup: %v", len(keys), keys[:min(3, len(keys))])
	}
}

// A delete still in the queue hides the saved record and its cached view.
func TestStoreQueuedDeleteHidesSavedRecord(t *testing.T) {
	s := newTestStore(t)
	s.AppendToGlobalQueue(saveStatsOp("Proxy", "example.com", "HK", 1))
	s.FlushQueue(true)
	if stats, _ := s.GetStatsForTarget("Proxy", "config", "example.com", ""); len(stats) != 1 {
		t.Fatalf("saved record not found: %v", stats)
	}
	if nodes, _ := s.GetAllNodesForGroup("Proxy", "config"); len(nodes) != 1 { // caches the group view
		t.Fatalf("GetAllNodesForGroup = %v", nodes)
	}

	s.AppendToGlobalQueue(StoreOperation{Type: OpDeleteData, KeyType: KeyTypeStats, Group: "Proxy", Config: "config", Target: "example.com", Node: "HK"})
	if stats, _ := s.GetStatsForTarget("Proxy", "config", "example.com", "HK"); len(stats) != 0 {
		t.Fatalf("leaf read returned a record a queued delete removed: %v", stats)
	}
	if stats, _ := s.GetStatsForTarget("Proxy", "config", "example.com", ""); len(stats) != 0 {
		t.Fatalf("target read returned a record a queued delete removed: %v", stats)
	}
	if all, _ := s.GetAllStats("Proxy", "config"); len(all) != 0 {
		t.Fatalf("group read returned a record a queued delete removed: %v", all)
	}
}

// Operations taken for a batch stay readable until the database has them, so a
// read-modify-write in between builds on them instead of on the value they replace.
func TestStoreOperationsReadableWhileBeingSaved(t *testing.T) {
	s := newTestStore(t)
	s.UpdateNodeState("Proxy", "config", "HK", func(state *NodeState) { state.BlockedUntil = 42 })

	batch := opQueue.drain(true)
	s.UpdateNodeState("Proxy", "config", "HK", func(state *NodeState) { state.ExitRegion = "HK" })
	if err := s.BatchSave(batch); err != nil {
		t.Fatal(err)
	}
	opQueue.saved(batch)
	s.FlushQueue(true)

	raw, ok := s.NodeStateBytes("Proxy", "config", "HK")
	var state NodeState
	if !ok || json.Unmarshal(raw, &state) != nil || state.BlockedUntil != 42 || state.ExitRegion != "HK" {
		t.Fatalf("stored state %s, want both updates", raw)
	}
	if len(opQueue.saving) != 0 {
		t.Fatalf("%d saved operations are still held", len(opQueue.saving))
	}
}

// A newer write of a cached group must be visible after it leaves the queue.
func TestStoreSavedWriteReplacesCachedView(t *testing.T) {
	s := newTestStore(t)
	s.UpdateNodeState("Proxy", "config", "HK", func(state *NodeState) { state.BlockedUntil = 1 })
	s.FlushQueue(true)
	if states, _ := s.GetNodeStates("Proxy", "config"); len(states) != 1 { // caches the group view
		t.Fatalf("GetNodeStates = %v", states)
	}

	s.UpdateNodeState("Proxy", "config", "HK", func(state *NodeState) { state.BlockedUntil = 2 })
	s.FlushQueue(true)
	states, _ := s.GetNodeStates("Proxy", "config")
	var state NodeState
	if json.Unmarshal(states["HK"], &state) != nil || state.BlockedUntil != 2 {
		t.Fatalf("GetNodeStates returned %s after the newer write was saved", states["HK"])
	}
}

func TestStorePrefetchKeepsBothNetworks(t *testing.T) {
	s := newTestStore(t)
	s.StorePrefetchResult("Proxy", "config", "example.com", false, []string{"tcp-node"}, []float64{1})
	s.StorePrefetchResult("Proxy", "config", "example.com", true, []string{"udp-node"}, []float64{1})
	for _, flushed := range []bool{false, true} {
		tcp, _ := s.GetPrefetchResult("Proxy", "config", "example.com", false)
		udp, _ := s.GetPrefetchResult("Proxy", "config", "example.com", true)
		if !slices.Equal(tcp, []string{"tcp-node"}) || !slices.Equal(udp, []string{"udp-node"}) {
			t.Fatalf("flushed=%v: tcp=%v udp=%v", flushed, tcp, udp)
		}
		s.FlushQueue(true)
	}
}

// The periodic host status check walks the node maps every finished connection writes
// (run with -race; the runtime may also abort on the concurrent map access).
func TestCheckHostStatusConcurrentWithUpdates(t *testing.T) {
	s := newTestStore(t)
	const group, config, target = "Proxy", "config", "example.com"
	metadata := &C.Metadata{Host: "www.example.com"}
	for i := range 8 {
		s.UpdateHostStatus(group, config, target, metadata, fmt.Sprintf("node-%d", i), 5, 100, true, true, 2, 10*time.Minute)
	}
	s.FlushQueue(true)

	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			name := fmt.Sprintf("node-%d", i%8)
			s.UpdateHostStatus(group, config, target, metadata, name, 5, 100, false, true, 0, 0)
			s.UpdateHostStatus(group, config, target, metadata, name, 5, 100, true, true, 2, 10*time.Minute)
		}
	})
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); {
		if _, err := s.CheckHostStatus(group, config, 100); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	writer.Wait()
}

// The limits follow the memory use they were computed for: several small steps that add up
// to a large change adjust them as one large step does.
func TestAdjustCacheParametersFollowsSlowDrift(t *testing.T) {
	s := newTestStore(t)
	usage := 0.30
	oldUsage := memoryUsage
	memoryUsage = func() float64 { return usage }
	globalCacheParams.mutex.Lock()
	savedTargets, savedThreshold, savedLast := globalCacheParams.MaxTargets, globalCacheParams.BatchSaveThreshold, globalCacheParams.LastMemoryUsage
	globalCacheParams.LastMemoryUsage = 0
	globalCacheParams.mutex.Unlock()
	t.Cleanup(func() {
		memoryUsage = oldUsage
		globalCacheParams.mutex.Lock()
		globalCacheParams.MaxTargets, globalCacheParams.BatchSaveThreshold, globalCacheParams.LastMemoryUsage = savedTargets, savedThreshold, savedLast
		globalCacheParams.mutex.Unlock()
	})
	maxTargets := func() int {
		globalCacheParams.mutex.RLock()
		defer globalCacheParams.mutex.RUnlock()
		return globalCacheParams.MaxTargets
	}

	s.AdjustCacheParameters()
	first := maxTargets()
	for _, step := range []float64{0.34, 0.38, 0.42} { // 4 points per check, 12 in all
		usage = step
		s.AdjustCacheParameters()
	}
	if maxTargets() == first {
		t.Fatalf("memory use rose from 0.30 to 0.42 in small steps, the limits stayed at %d", first)
	}
}
