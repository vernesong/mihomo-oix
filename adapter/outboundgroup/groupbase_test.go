package outboundgroup

import (
	"slices"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type changingGroupProvider struct {
	urlTestFakeProvider
	next  []C.Proxy
	reads int
}

func (*changingGroupProvider) VehicleType() P.VehicleType { return P.File }
func (p *changingGroupProvider) Proxies() []C.Proxy {
	p.reads++
	if p.reads > 1 && p.next != nil {
		return p.next
	}
	return p.proxies
}

func TestGroupFilterUsesOneProviderSnapshot(t *testing.T) {
	one, two := newURLTestFakeProxy("one", 1), newURLTestFakeProxy("two", 2)
	pd := &changingGroupProvider{next: []C.Proxy{two}}
	pd.proxies = []C.Proxy{one}
	gb := NewGroupBase(GroupBaseOption{Filter: "^one$`^two$", Providers: []P.ProxyProvider{pd}})
	for range 2 {
		if got := gb.GetProxies(false); !slices.Equal(got, []C.Proxy{one}) || pd.reads != 1 {
			t.Fatalf("got %d proxies from %d reads, want only the first snapshot", len(got), pd.reads)
		}
	}
}

func TestGroupFilterOrderAcrossProviders(t *testing.T) {
	one, two := newURLTestFakeProxy("one", 1), newURLTestFakeProxy("two", 2)
	other := newURLTestFakeProxy("other", 3)
	explicit := newURLTestFakeProxy("explicit", 4)
	pd := &changingGroupProvider{}
	pd.proxies = []C.Proxy{one, other, newURLTestFakeProxy("two", 5)}
	fixed := &urlTestFakeProvider{proxies: []C.Proxy{explicit, two}}
	gb := NewGroupBase(GroupBaseOption{Filter: "^t`^one$`^two$", Providers: []P.ProxyProvider{fixed, pd}})
	if got := gb.GetProxies(false); !slices.Equal(got, []C.Proxy{two, one, explicit}) {
		t.Fatalf("got %v, want filter order, first matching proxy and unmatched explicit entries last", got)
	}
}

func TestGroupIncludeAllMatchesOnce(t *testing.T) {
	one, two := newURLTestFakeProxy("one", 1), newURLTestFakeProxy("two", 2)
	proxies := map[string]C.Proxy{"COMPATIBLE": newURLTestFakeProxy("fallback", 0), "one": one, "two": two}
	group, err := ParseProxyGroup(map[string]any{
		"type": "select", "name": "test", "include-all-proxies": true, "filter": "^t`o`^one$",
	}, proxies, make(map[string]P.ProxyProvider), []string{"one", "two"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := group.Proxies(); !slices.Equal(got, []C.Proxy{one, two}) {
		t.Fatalf("got %d proxies, want each once in source order", len(got))
	}
}

func TestGroupRejectsInvalidFilters(t *testing.T) {
	proxies := map[string]C.Proxy{"COMPATIBLE": newURLTestFakeProxy("fallback", 0)}
	for _, field := range []string{"filter", "exclude-filter"} {
		t.Run(field, func(t *testing.T) {
			providers := make(map[string]P.ProxyProvider)
			_, err := ParseProxyGroup(map[string]any{
				"type": "select", "name": "test", "include-all-proxies": true, field: "valid`[",
			}, proxies, providers, nil, nil)
			if err == nil || !strings.Contains(err.Error(), field) || len(providers) != 0 {
				t.Fatalf("invalid %s: err=%v, registered %d providers", field, err, len(providers))
			}
		})
	}
}

func TestGroupFilterKeepsProviderAndExplicitOrder(t *testing.T) {
	first, second := newURLTestFakeProxy("same", 1), newURLTestFakeProxy("same", 2)
	kept, removed := newURLTestFakeProxy("kept", 3), newURLTestFakeProxy("removed", 4)
	fixed := &urlTestFakeProvider{proxies: []C.Proxy{removed, kept}}
	a, b := &changingGroupProvider{}, &changingGroupProvider{}
	a.proxies, b.proxies = []C.Proxy{first, first}, []C.Proxy{second}
	gb := NewGroupBase(GroupBaseOption{
		Filter: "^same$", ExcludeFilter: "^removed$", Providers: []P.ProxyProvider{a, fixed, b},
	})
	if got := gb.GetProxies(false); !slices.Equal(got, []C.Proxy{first, kept, second}) {
		t.Fatalf("unexpected single-filter order: %v", got)
	}
	if !slices.Equal(fixed.proxies, []C.Proxy{removed, kept}) {
		t.Fatal("exclusion changed the provider's slice")
	}
}
