package provider

import (
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type ruleUpdateTunnel struct {
	P.Tunnel
	updates utils.Callback[P.RuleProvider]
}

func (t *ruleUpdateTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return &t.updates
}

func TestRuleProviderConcurrentReload(t *testing.T) {
	defer SetTunnel(tunnel)
	SetTunnel(&ruleUpdateTunnel{})
	const host = "keep.example"
	payload := []string{host}
	file := resource.NewFileVehicle(filepath.Join(t.TempDir(), "rules"))
	rp := NewRuleSetProvider("download", P.Domain, P.TextRule, 0, file, payload, nil, nil).(*RuleSetProvider)
	defer rp.Close()
	inline := NewInlineProvider("inline", P.Domain, payload, nil)
	before := rp.Strategy().(ruleStrategy)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 32 {
			body := host
			if i%2 == 1 {
				body += "\nnew.example"
			}
			if _, _, err := rp.SideUpdate([]byte(body)); err != nil {
				t.Error(err)
				return
			}
			if err := inline.Update(); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Go(func() {
		for range 128 {
			for _, p := range []P.RuleProvider{rp, inline} {
				if !p.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}) || p.Count() == 0 || p.Strategy() == nil {
					t.Errorf("%s lost its active rules", p.Name())
					return
				}
				if _, err := json.Marshal(p); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
	wg.Wait()
	if before.Count() != 1 || rp.Count() != 2 || !rp.Match(&C.Metadata{Host: "new.example"}, C.RuleMatchHelper{}) {
		t.Fatal("reloading must publish the new rule set without mutating the old one")
	}
}
