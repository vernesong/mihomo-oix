package wrapper

import (
	"fmt"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
)

func wrappedRules(n int) []C.Rule {
	rules := make([]C.Rule, n)
	for i := range rules {
		rules[i] = NewRuleWrapper(RC.NewDomain(fmt.Sprintf("www.filler%d.example", i), "DIRECT"))
	}
	return rules
}

// walk matches the way tunnel.match does: one helper for the whole rule list.
func walk(rules []C.Rule, metadata *C.Metadata, helper C.RuleMatchHelper) {
	for _, rule := range rules {
		if ok, _ := rule.Match(metadata, helper); ok {
			return
		}
	}
}

func TestRuleWrapperRecordsWalkTime(t *testing.T) {
	rules := wrappedRules(3)
	metadata := &C.Metadata{Host: "www.filler2.example"}

	walkStart := time.Now().Add(-time.Hour) // any instant the walk was given
	walk(rules, metadata, C.RuleMatchHelper{Now: walkStart})
	for i, rule := range rules[:2] {
		w := rule.(*RuleWrapper)
		if w.MissCount() != 1 || !w.MissAt().Equal(walkStart) {
			t.Fatalf("rule %d: miss count %d at %v, want 1 at the walk time", i, w.MissCount(), w.MissAt())
		}
	}
	if w := rules[2].(*RuleWrapper); w.HitCount() != 1 || !w.HitAt().Equal(walkStart) {
		t.Fatalf("matching rule: hit count %d at %v, want 1 at the walk time", w.HitCount(), w.HitAt())
	}

	// a caller without a walk time still gets the current time
	before := time.Now()
	walk(rules, metadata, C.RuleMatchHelper{})
	if at := rules[0].(*RuleWrapper).MissAt(); at.Before(before.Truncate(time.Microsecond)) {
		t.Fatalf("miss time %v is older than the walk", at)
	}
}

func BenchmarkWrappedRuleWalk(b *testing.B) {
	rules := wrappedRules(2000)
	metadata := &C.Metadata{Host: "www.nomatch.example"}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			walk(rules, metadata, C.RuleMatchHelper{Now: time.Now()})
		}
	})
}
