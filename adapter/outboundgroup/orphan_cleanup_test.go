package outboundgroup

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

type smartTypeFakeProxy struct {
	*urlTestFakeProxy
}

func (p *smartTypeFakeProxy) Type() C.AdapterType { return C.Smart }

type countingOrphanStore struct {
	*smart.Store
	listCalls int
	listErr   error
}

func (c *countingOrphanStore) GetAllGroupsForConfig(config string) ([]string, error) {
	c.listCalls++
	if c.listErr != nil {
		return nil, c.listErr
	}
	return c.Store.GetAllGroupsForConfig(config)
}

func seedOrphanTestGroup(t *testing.T, store *smart.Store, config, group string) {
	t.Helper()
	record, err := json.Marshal(&smart.StatsRecord{Success: 10, LastUsed: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	store.AppendToGlobalQueue(smart.StoreOperation{
		Type:   smart.OpSaveStats,
		Group:  group,
		Config: config,
		Target: "example.com",
		Node:   "node-00",
		Data:   record,
	})
	store.FlushQueue(true)
}

func orphanTestGroupRows(t *testing.T, store *smart.Store, config, group string) int {
	t.Helper()
	rows, err := store.DBViewPrefixScan(smart.FormatDBKey(smart.KeyTypeStats, config, group), -1)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

func TestOrphanedGroupsCleanupSkipsUnchangedGroupSet(t *testing.T) {
	_, proxies := newSmartTestNodes(1)
	s := newSmartTestGroup(t, "orphan-keep", proxies)
	config := s.configName

	prevProxies, prevProviders := tunnel.Proxies(), tunnel.Providers()
	t.Cleanup(func() {
		tunnel.UpdateProxies(prevProxies, prevProviders)
		_ = s.store.FlushByGroup("orphan-keep", config)
		_ = s.store.FlushByGroup("orphan-drop", config)
	})

	seedOrphanTestGroup(t, s.store, config, "orphan-keep")
	seedOrphanTestGroup(t, s.store, config, "orphan-drop")

	keepProxy := &smartTypeFakeProxy{urlTestFakeProxy: newURLTestFakeProxy("orphan-keep", 10)}
	dropProxy := &smartTypeFakeProxy{urlTestFakeProxy: newURLTestFakeProxy("orphan-drop", 10)}

	tunnel.UpdateProxies(map[string]C.Proxy{
		"orphan-keep": keepProxy,
		"orphan-drop": dropProxy,
		"regular-a":   newURLTestFakeProxy("regular-a", 10),
	}, prevProviders)

	store := &countingOrphanStore{Store: s.store}
	var cleaner orphanGroupCleaner

	cleaner.cleanup(store)
	if store.listCalls != 1 {
		t.Fatalf("first cleanup listed the store %d times, want 1", store.listCalls)
	}

	// Non-Smart proxies changing must not trigger another scan while Smart groups stay the same.
	tunnel.UpdateProxies(map[string]C.Proxy{
		"orphan-keep": keepProxy,
		"orphan-drop": dropProxy,
		"regular-b":   newURLTestFakeProxy("regular-b", 10),
	}, prevProviders)

	cleaner.cleanup(store)
	if store.listCalls != 1 {
		t.Fatalf("second cleanup with unchanged Smart groups listed the store %d times, want 1", store.listCalls)
	}
	if rows := orphanTestGroupRows(t, s.store, config, "orphan-drop"); rows != 1 {
		t.Fatalf("orphan-drop has %d rows while still configured, want 1", rows)
	}

	// Removing a Smart group triggers a new scan and flushes the disappeared group's data.
	tunnel.UpdateProxies(map[string]C.Proxy{
		"orphan-keep": keepProxy,
	}, prevProviders)

	cleaner.cleanup(store)
	if store.listCalls != 2 {
		t.Fatalf("cleanup after Smart group change listed the store %d times, want 2", store.listCalls)
	}
	if rows := orphanTestGroupRows(t, s.store, config, "orphan-drop"); rows != 0 {
		t.Fatalf("disappeared group orphan-drop still has %d rows, want 0", rows)
	}
	if rows := orphanTestGroupRows(t, s.store, config, "orphan-keep"); rows != 1 {
		t.Fatalf("kept group orphan-keep has %d rows, want 1", rows)
	}

	cleaner.cleanup(store)
	if store.listCalls != 2 {
		t.Fatalf("cleanup after settling on new group set listed the store %d times, want 2", store.listCalls)
	}
}

func TestOrphanedGroupsCleanupRetriesAfterListError(t *testing.T) {
	_, proxies := newSmartTestNodes(1)
	s := newSmartTestGroup(t, "orphan-retry-keep", proxies)
	config := s.configName

	prevProxies, prevProviders := tunnel.Proxies(), tunnel.Providers()
	t.Cleanup(func() {
		tunnel.UpdateProxies(prevProxies, prevProviders)
		_ = s.store.FlushByGroup("orphan-retry-keep", config)
		_ = s.store.FlushByGroup("orphan-retry-gone", config)
	})

	seedOrphanTestGroup(t, s.store, config, "orphan-retry-keep")
	seedOrphanTestGroup(t, s.store, config, "orphan-retry-gone")

	tunnel.UpdateProxies(map[string]C.Proxy{
		"orphan-retry-keep": &smartTypeFakeProxy{urlTestFakeProxy: newURLTestFakeProxy("orphan-retry-keep", 10)},
	}, prevProviders)

	store := &countingOrphanStore{Store: s.store, listErr: errors.New("list failed")}
	var cleaner orphanGroupCleaner

	cleaner.cleanup(store)
	if store.listCalls != 1 {
		t.Fatalf("failed cleanup listed the store %d times, want 1", store.listCalls)
	}
	if rows := orphanTestGroupRows(t, s.store, config, "orphan-retry-gone"); rows != 1 {
		t.Fatalf("orphan-retry-gone has %d rows after failed listing, want 1", rows)
	}

	store.listErr = nil
	cleaner.cleanup(store)
	if store.listCalls != 2 {
		t.Fatalf("retry after failed listing listed the store %d times, want 2", store.listCalls)
	}
	if rows := orphanTestGroupRows(t, s.store, config, "orphan-retry-gone"); rows != 0 {
		t.Fatalf("orphan-retry-gone still has %d rows after retry, want 0", rows)
	}
	if rows := orphanTestGroupRows(t, s.store, config, "orphan-retry-keep"); rows != 1 {
		t.Fatalf("orphan-retry-keep has %d rows, want 1", rows)
	}

	cleaner.cleanup(store)
	if store.listCalls != 2 {
		t.Fatalf("cleanup after successful retry listed the store %d times, want 2", store.listCalls)
	}
}
