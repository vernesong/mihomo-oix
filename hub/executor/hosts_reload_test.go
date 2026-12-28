package executor

import (
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
)

func TestHostsReloadDuringLookup(t *testing.T) {
	previous := resolver.DefaultHosts
	t.Cleanup(func() { resolver.DefaultHosts = previous })
	tree := trie.New[resolver.HostValue]()
	v, err := resolver.NewHostValueByDomain("answer.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.Insert("alias.example", v); err != nil {
		t.Fatal(err)
	}
	updateHosts(tree)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			updateHosts(tree)
		}
	})
	for range 100 {
		if node, ok := resolver.DefaultHosts.Search("alias.example", true); !ok || node.Domain != "answer.example" {
			t.Error("host lost during reload")
		}
	}
	wg.Wait()
}
