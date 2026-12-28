package outboundgroup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

var smartTestHome sync.Once

// smartTestNode is a node whose health the test controls.
type smartTestNode struct {
	*urlTestFakeProxy
	up    atomic.Bool
	dials atomic.Int64
}

func (n *smartTestNode) AliveForTestUrl(string) bool { return n.up.Load() }

func (n *smartTestNode) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	n.dials.Add(1)
	return &urlTestFakeConn{}, nil
}

func (n *smartTestNode) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, errors.New("no udp")
}

func newSmartTestNodes(count int) ([]*smartTestNode, []C.Proxy) {
	nodes := make([]*smartTestNode, count)
	proxies := make([]C.Proxy, count)
	for i := range nodes {
		nodes[i] = &smartTestNode{urlTestFakeProxy: newURLTestFakeProxy(fmt.Sprintf("node-%02d", i), 100)}
		nodes[i].up.Store(true)
		proxies[i] = nodes[i]
	}
	return nodes, proxies
}

func newSmartTestGroup(t *testing.T, name string, proxies []C.Proxy) *Smart {
	t.Helper()
	smartTestHome.Do(func() {
		dir, err := os.MkdirTemp("", "smart-group-test-")
		if err != nil {
			t.Fatal(err)
		}
		C.SetHomeDir(dir)
		C.SetConfig(filepath.Join(dir, "config.yaml"))
	})
	s, err := NewSmart(GroupCommonOption{Name: name, URL: C.DefaultTestURL}, SmartOption{}, proxies[0], []P.ProxyProvider{&urlTestFakeProvider{proxies: proxies}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func smartTestMetadata(host string) *C.Metadata {
	return &C.Metadata{NetWork: C.TCP, Type: C.HTTP, Host: host, DstPort: 443}
}

// A target every node is excluded from must fail the dial: the tunnel dereferences any
// connection returned without an error, and rule matching walks Unwrap.
func TestSmartWithoutCandidateFailsInsteadOfReturningNil(t *testing.T) {
	nodes, proxies := newSmartTestNodes(1)
	s := newSmartTestGroup(t, "smart-no-candidate", proxies)

	host := "blocked.example.org"
	target := smart.GetEffectiveTarget(host, "")
	// a manual block of the only node for the target, then its health check fails
	s.store.UpdateHostStatus(s.Name(), s.configName, target, smartTestMetadata(host), "node-00", s.maxFailedTimes, int(s.hostFailLimit.Load()), true, true, blockCodeManual, 0)
	nodes[0].up.Store(false)

	if candidates, _, _ := s.selectProxies(smartTestMetadata(host), s.GetProxies(true)); len(candidates) != 0 {
		t.Skipf("the node is still a candidate (%d), the scenario no longer excludes it", len(candidates))
	}

	conn, err := s.DialContext(context.Background(), smartTestMetadata(host))
	if conn != nil || !errors.Is(err, errNoSmartCandidate) {
		t.Fatalf("DialContext = (%v, %v), want (nil, errNoSmartCandidate)", conn, err)
	}
	pc, err := s.ListenPacketContext(context.Background(), &C.Metadata{NetWork: C.UDP, Host: host, DstPort: 443})
	if pc != nil || !errors.Is(err, errNoSmartCandidate) {
		t.Fatalf("ListenPacketContext = (%v, %v), want (nil, errNoSmartCandidate)", pc, err)
	}
	if p := s.Unwrap(smartTestMetadata(host), false); p == nil {
		t.Fatal("Unwrap returned nil")
	}
	if nodes[0].dials.Load() != 0 {
		t.Fatal("the excluded node was dialed")
	}
}

// The fixed node is set through the API while connections are being dialed (run with -race).
func TestSmartFixedNodeConcurrentAccess(t *testing.T) {
	_, proxies := newSmartTestNodes(4)
	s := newSmartTestGroup(t, "smart-fixed-race", proxies)

	var workers sync.WaitGroup
	workers.Go(func() {
		for i := range 200 {
			s.ForceSet(fmt.Sprintf("node-%02d", i%4))
		}
		s.ForceSet("")
	})
	workers.Go(func() {
		for range 200 {
			_ = s.Unwrap(smartTestMetadata("example.com"), false)
			_ = s.Now()
		}
	})
	workers.Wait()
}

// Now clears a fixed node that left the group, but never a selection made meanwhile.
func TestSmartNowKeepsAConcurrentSelection(t *testing.T) {
	_, proxies := newSmartTestNodes(2)
	s := newSmartTestGroup(t, "smart-now-cas", proxies)

	s.ForceSet("gone")
	if now := s.Now(); now != "Smart - Select" || s.selected.Load() != "" {
		t.Fatalf("Now = %q with fixed %q, want the stale selection cleared", now, s.selected.Load())
	}

	// a selection the API stores between Now's read and its reset survives
	if s.selected.CompareAndSwap("gone", "") {
		t.Fatal("compare-and-swap cleared an unrelated selection")
	}
	s.ForceSet("node-01")
	if now := s.Now(); now != "node-01" {
		t.Fatalf("Now = %q, want node-01", now)
	}
}

func TestSelectorConcurrentSelection(t *testing.T) {
	_, proxies := newSmartTestNodes(4)
	s, err := NewSelector(GroupCommonOption{Name: "selector-race"}, SelectorOption{DefaultSelected: "node-02"}, proxies[0], []P.ProxyProvider{&urlTestFakeProvider{proxies: proxies}})
	if err != nil {
		t.Fatal(err)
	}
	if now := s.Now(); now != "node-02" {
		t.Fatalf("default selection = %q, want node-02", now)
	}

	var workers sync.WaitGroup
	workers.Go(func() {
		for i := range 200 {
			_ = s.Set(fmt.Sprintf("node-%02d", i%4))
		}
	})
	workers.Go(func() {
		for range 200 {
			_ = s.Unwrap(nil, false)
			_ = s.Now()
		}
	})
	workers.Wait()
}

// timedTasks counts the live goroutines of runTimedTask, group and shared ones alike.
func timedTasks(t *testing.T) int {
	t.Helper()
	time.Sleep(100 * time.Millisecond) // cancelled tasks leave asynchronously
	var buf bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&buf, 2)
	return strings.Count(buf.String(), "created by github.com/metacubex/mihomo/adapter/outboundgroup.runTimedTask")
}

// A reload builds the new groups before it closes the old ones: the shared tasks keep
// running across it, stop with the last group, and every close saves the queue.
func TestSmartSharedTasksAcrossReload(t *testing.T) {
	_, proxies := newSmartTestNodes(1)
	base := timedTasks(t)

	first := newSmartTestGroup(t, "smart-reload", proxies)
	perGroup := timedTasks(t) - base
	if perGroup <= 3 {
		t.Fatalf("one group runs %d tasks, want its own plus the 3 shared ones", perGroup)
	}

	second := newSmartTestGroup(t, "smart-reload", proxies)
	_ = first.Close()
	if got := timedTasks(t) - base; got != perGroup {
		t.Fatalf("after the reload %d tasks run, want %d: the shared tasks must survive their first group", got, perGroup)
	}
	_ = first.Close() // a second close must not release the shared tasks again
	if got := timedTasks(t) - base; got != perGroup {
		t.Fatalf("a repeated Close changed the running tasks to %d, want %d", got, perGroup)
	}

	record, _ := json.Marshal(&smart.StatsRecord{Success: 10, LastUsed: time.Now().Unix()})
	second.store.AppendToGlobalQueue(smart.StoreOperation{Type: smart.OpSaveStats, Group: second.Name(), Config: second.configName, Target: "example.com", Node: "node-00", Data: record})
	_ = second.Close()
	if got := timedTasks(t) - base; got != 0 {
		t.Fatalf("%d tasks still run after every group closed", got)
	}
	rows, err := second.store.DBViewPrefixScan(smart.FormatDBKey(smart.KeyTypeStats, second.configName, second.Name()), -1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("the queued record was not saved by the last close: %d rows, %v", len(rows), err)
	}
}

func TestSmartDialDeadline(t *testing.T) {
	cases := []struct {
		historyMs int64
		want      time.Duration
	}{
		{0, 5 * time.Second},       // nothing remembered: the caller's limit
		{1, minDialTimeout},        // a 1ms multiplexed stream open must not become 5ms
		{30, minDialTimeout},       // a fast node keeps room for an ordinary handshake
		{400, 2 * time.Second},     // a slow node fails at five times its usual connect
		{60_000, 5 * time.Second},  // never beyond the caller's limit
		{1 << 62, 5 * time.Second}, // nor when the product overflows
		{-5, 5 * time.Second},      // a corrupt record is ignored
	}
	for _, c := range cases {
		if got := dialDeadline(c.historyMs, 5*time.Second); got != c.want {
			t.Errorf("dialDeadline(%dms) = %v, want %v", c.historyMs, got, c.want)
		}
	}
}

// Delays within one tolerance count as equal, but the order must still be a total order:
// a pairwise "close enough" comparison put the slowest node first.
func TestSmartToleranceKeepsFastNodesFirst(t *testing.T) {
	nodes, proxies := newSmartTestNodes(20)
	for i, n := range nodes {
		n.delay = uint16(800 - 40*i) // node-00 is the slowest
	}
	s := newSmartTestGroup(t, "smart-tolerance", proxies)
	s.tolerance = 50

	md := smartTestMetadata("tolerance.example.com")
	selected, _ := s.filterProxies(md, smart.GetEffectiveTarget(md.Host, ""), nil, nil, proxies, maxSelected, false)
	if len(selected) != maxSelected {
		t.Fatalf("%d candidates, want %d", len(selected), maxSelected)
	}
	for i := 1; i < len(selected); i++ {
		prev, cur := selected[i-1].LastDelayForTestUrl(""), selected[i].LastDelayForTestUrl("")
		if prev/s.tolerance > cur/s.tolerance {
			t.Fatalf("candidate %d (%dms) is ranked before a node a tolerance faster (%dms)", i-1, prev, cur)
		}
	}
	if first := selected[0].LastDelayForTestUrl(""); first > 2*s.tolerance {
		t.Fatalf("the first candidate has %dms although a 40ms node exists", first)
	}
}

func TestSmartPolicyPriorityRejectsNonFiniteFactors(t *testing.T) {
	_, proxies := newSmartTestNodes(1)
	s := newSmartTestGroup(t, "smart-priority", proxies)
	s.policyPriority = nil
	s.applyPolicyPriority("a:NaN;b:+Inf;c:Inf;d:-1;e:0;f:1.5")
	if len(s.policyPriority) != 1 || s.policyPriority[0].pattern != "f" || s.policyPriority[0].factor != 1.5 {
		t.Fatalf("accepted rules %+v, want only f:1.5", s.policyPriority)
	}
}
