package provider

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type healthCheckProbe struct {
	C.Proxy
	name  string
	calls atomic.Int32
	probe func(context.Context, string, utils.IntRanges[uint16])
}

func (p *healthCheckProbe) Name() string                    { return p.name }
func (*healthCheckProbe) AliveForTestUrl(string) bool       { return true }
func (*healthCheckProbe) LastDelayForTestUrl(string) uint16 { return 1 }
func (p *healthCheckProbe) URLTest(ctx context.Context, url string, status utils.IntRanges[uint16]) (uint16, error) {
	p.calls.Add(1)
	if p.probe != nil {
		p.probe(ctx, url, status)
	}
	return 1, nil
}

func TestProviderRepeatedInitialSharesHealthCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probe := &healthCheckProbe{name: "probe"}
		hc := NewHealthCheck([]C.Proxy{probe}, "https://fixture.invalid/", 0, 10, false, nil)
		p := &baseProvider{healthCheck: hc}
		defer p.Close()
		for range 2 {
			if err := p.Initial(); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			// Let the one-second result cache expire between calls.
			time.Sleep(2 * time.Second)
		}
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if got := probe.calls.Load(); got != 2 {
			t.Errorf("health checks = %d, want one initial check and one tick", got)
		}
		_ = p.Close()
		before := probe.calls.Load()
		_ = p.Initial()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := probe.calls.Load(); got != before {
			t.Errorf("closed provider started %d more checks", got-before)
		}
	})
}

func TestHealthCheckProxiesCanChangeDuringACheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var canceled bool
		old := &healthCheckProbe{name: "old", probe: func(ctx context.Context, _ string, _ utils.IntRanges[uint16]) {
			<-ctx.Done()
			canceled = ctx.Err() == context.Canceled
		}}
		fresh := &healthCheckProbe{name: "fresh"}
		hc := NewHealthCheck([]C.Proxy{old}, "https://fixture.invalid/", 0, 0, false, nil)
		defer hc.close()
		go hc.check()
		synctest.Wait()
		hc.setProxies([]C.Proxy{fresh})
		go hc.check()
		synctest.Wait()
		if !canceled {
			t.Error("replaced probe was not canceled")
		}
		if old.calls.Load() != 1 || fresh.calls.Load() != 1 {
			t.Errorf("before old timeout: old=%d fresh=%d", old.calls.Load(), fresh.calls.Load())
		}
	})
}

func TestHealthCheckCacheBelongsToProxyList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := &healthCheckProbe{name: "first"}, &healthCheckProbe{name: "second"}
		hc := NewHealthCheck([]C.Proxy{first}, "https://fixture.invalid/", 0, 0, false, nil)
		defer hc.close()
		hc.check()
		hc.setProxies([]C.Proxy{second})
		hc.check()
		hc.check()
		if first.calls.Load() != 1 || second.calls.Load() != 1 {
			t.Fatalf("first=%d second=%d, want one check per list", first.calls.Load(), second.calls.Load())
		}
	})
}

func TestHealthCheckCloseStopsQueuedProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probe := &healthCheckProbe{name: "blocked", probe: func(ctx context.Context, _ string, _ utils.IntRanges[uint16]) {
			<-ctx.Done()
		}}
		proxies := make([]C.Proxy, 25)
		for i := range proxies {
			proxies[i] = probe
		}
		hc := NewHealthCheck(proxies, "https://fixture.invalid/", 0, 0, false, nil)
		go hc.check()
		synctest.Wait()
		running := probe.calls.Load()
		hc.close()
		synctest.Wait()
		if running != 10 || probe.calls.Load() != running {
			t.Fatalf("active=%d total=%d, want only the 10 admitted probes", running, probe.calls.Load())
		}
	})
}

func TestHealthCheckSharedURLIncludesUnfilteredGroup(t *testing.T) {
	const url = "https://shared.invalid/"
	for _, filters := range [][]string{{"^one$", ""}, {"", "^one$"}} {
		one, two := &healthCheckProbe{name: "one"}, &healthCheckProbe{name: "two"}
		hc := NewHealthCheck([]C.Proxy{one, two}, "", 0, 0, false, nil)
		for _, filter := range filters {
			hc.registerHealthCheckTask(url, nil, filter, 0)
		}
		hc.check()
		hc.close()
		if one.calls.Load() != 1 || two.calls.Load() != 1 {
			t.Errorf("filters=%q: one=%d two=%d, want both once", filters, one.calls.Load(), two.calls.Load())
		}
	}
}

func TestHealthCheckRegisterDuringCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const url = "https://shared.invalid/"
		status, err := utils.NewUnsignedRanges[uint16]("204")
		if err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		check := func(_ context.Context, got string, expected utils.IntRanges[uint16]) {
			if got != url || expected.String() != "204" {
				t.Errorf("URL=%q expected=%s, want original registration", got, expected.String())
			}
			<-release
		}
		one, two := &healthCheckProbe{name: "one", probe: check}, &healthCheckProbe{name: "two", probe: check}
		other := &healthCheckProbe{name: "other"}
		hc := NewHealthCheck([]C.Proxy{one, two, other}, "", 0, 0, false, nil)
		defer hc.close()
		hc.registerHealthCheckTask(url, status, "^one$", 0)
		go hc.check()
		synctest.Wait()
		hc.registerHealthCheckTask(url, nil, "^two$`^one$", 0)
		close(release)
		synctest.Wait()
		hc.check()
		hc.registerHealthCheckTask(url, nil, "^two$", 0)
		hc.check()
		if one.calls.Load() != 2 || two.calls.Load() != 1 || other.calls.Load() != 0 {
			t.Errorf("one=%d two=%d other=%d, want 2/1/0", one.calls.Load(), two.calls.Load(), other.calls.Load())
		}
	})
}
