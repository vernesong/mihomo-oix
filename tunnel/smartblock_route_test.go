package tunnel

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

type smartBlockRouteProxy struct {
	C.Proxy
	name      string
	typ       C.AdapterType
	next      C.Proxy
	unwrapped int
	touched   bool
}

func (p *smartBlockRouteProxy) Name() string {
	return p.name
}

func (p *smartBlockRouteProxy) Type() C.AdapterType {
	return p.typ
}

func (p *smartBlockRouteProxy) Unwrap(_ *C.Metadata, touch bool) C.Proxy {
	p.unwrapped++
	if touch {
		p.touched = true
	}
	return p.next
}

// Global and SpecialProxy routes bypass match(), so resolveMetadata must track
// SmartBlock itself whenever the chosen proxy can reach a Smart group.
func TestResolveMetadataSmartBlock(t *testing.T) {
	origMode := Mode()
	origProxies := Proxies()
	origProviders := Providers()
	t.Cleanup(func() {
		SetMode(origMode)
		UpdateProxies(origProxies, origProviders)
	})

	t.Run("global_reaches_smart", func(t *testing.T) {
		smart := &smartBlockRouteProxy{name: "SMART", typ: C.Smart}
		fallback := &smartBlockRouteProxy{name: "FALLBACK", typ: C.Fallback, next: smart}
		global := &smartBlockRouteProxy{name: "GLOBAL", typ: C.Selector, next: fallback}
		SetMode(Global)
		UpdateProxies(map[string]C.Proxy{
			"GLOBAL":   global,
			"FALLBACK": fallback,
			"SMART":    smart,
		}, nil)

		meta := &C.Metadata{
			Host:    "example.com",
			DstIP:   netip.MustParseAddr("198.51.100.1"),
			DstPort: 443,
			DNSMode: C.DNSMapping,
		}
		proxy, _, err := resolveMetadata(meta)
		if err != nil {
			t.Fatalf("resolveMetadata error: %v", err)
		}
		if proxy != global {
			t.Fatalf("got proxy %v, want GLOBAL", proxy)
		}
		if smart.unwrapped != 0 {
			t.Fatalf("Smart proxy was unwrapped %d times, want 0", smart.unwrapped)
		}
		if global.touched || fallback.touched {
			t.Fatal("Unwrap must be called with touch=false")
		}
		if got := meta.SmartBlock.String(); got != "normal" {
			t.Fatalf("SmartBlock = %q, want %q", got, "normal")
		}

		// Dialing copies metadata with Pure(); tracking must happen beforehand so
		// the copy shares the SmartBlock state.
		dialMeta := meta.Pure()
		if dialMeta == meta {
			t.Fatal("expected Pure() to return a copy")
		}
		meta.SmartBlock.Block()
		if !meta.SmartBlock.Blocked() || !dialMeta.SmartBlock.Blocked() {
			t.Fatalf("Block() did not mark tracked metadata blocked (meta=%q, dial=%q)",
				meta.SmartBlock.String(), dialMeta.SmartBlock.String())
		}

		degradeMeta := &C.Metadata{Host: "example.com", DstPort: 443}
		if _, _, err := resolveMetadata(degradeMeta); err != nil {
			t.Fatalf("resolveMetadata error: %v", err)
		}
		degradeMeta.SmartBlock.Degrade()
		if !degradeMeta.SmartBlock.Degraded() {
			t.Fatalf("Degrade() did not mark tracked metadata degraded (got %q)", degradeMeta.SmartBlock.String())
		}
	})

	t.Run("special_proxy_smart", func(t *testing.T) {
		smart := &smartBlockRouteProxy{name: "SMART", typ: C.Smart}
		selector := &smartBlockRouteProxy{name: "GROUP", typ: C.Selector, next: smart}
		SetMode(Rule)
		UpdateProxies(map[string]C.Proxy{
			"SMART": smart,
			"GROUP": selector,
		}, nil)

		for _, target := range []string{"SMART", "GROUP"} {
			meta := &C.Metadata{Host: "example.com", DstPort: 443, SpecialProxy: target}
			proxy, _, err := resolveMetadata(meta)
			if err != nil {
				t.Fatalf("resolveMetadata(%s) error: %v", target, err)
			}
			if proxy == nil || proxy.Name() != target {
				t.Fatalf("resolveMetadata(%s) got proxy %v", target, proxy)
			}
			meta.SmartBlock.Block()
			if !meta.SmartBlock.Blocked() {
				t.Fatalf("SpecialProxy %s: Block() did not mark metadata blocked", target)
			}
		}
		if smart.unwrapped != 0 {
			t.Fatalf("Smart proxy was unwrapped %d times, want 0", smart.unwrapped)
		}
		if selector.touched {
			t.Fatal("Unwrap must be called with touch=false")
		}
	})

	t.Run("global_plain_proxy", func(t *testing.T) {
		plain := &smartBlockRouteProxy{name: "PLAIN", typ: C.Direct}
		global := &smartBlockRouteProxy{name: "GLOBAL", typ: C.Selector, next: plain}
		SetMode(Global)
		UpdateProxies(map[string]C.Proxy{
			"GLOBAL": global,
			"PLAIN":  plain,
		}, nil)

		meta := &C.Metadata{Host: "example.com", DstPort: 443}
		proxy, _, err := resolveMetadata(meta)
		if err != nil {
			t.Fatalf("resolveMetadata error: %v", err)
		}
		if proxy != global {
			t.Fatalf("got proxy %v, want GLOBAL", proxy)
		}
		if got := meta.SmartBlock.String(); got != "" {
			t.Fatalf("SmartBlock = %q, want empty", got)
		}
		meta.SmartBlock.Block()
		if meta.SmartBlock.Blocked() || meta.SmartBlock.String() != "" {
			t.Fatalf("plain route should stay untracked, got %q", meta.SmartBlock.String())
		}
	})

	t.Run("global_cycle_stops", func(t *testing.T) {
		a := &smartBlockRouteProxy{name: "GLOBAL", typ: C.Selector}
		b := &smartBlockRouteProxy{name: "LOOP", typ: C.Fallback, next: a}
		a.next = b
		SetMode(Global)
		UpdateProxies(map[string]C.Proxy{
			"GLOBAL": a,
			"LOOP":   b,
		}, nil)

		meta := &C.Metadata{Host: "example.com", DstPort: 443}
		if _, _, err := resolveMetadata(meta); err != nil {
			t.Fatalf("resolveMetadata error: %v", err)
		}
		if got := meta.SmartBlock.String(); got != "" {
			t.Fatalf("cycle route SmartBlock = %q, want empty", got)
		}
	})
}
