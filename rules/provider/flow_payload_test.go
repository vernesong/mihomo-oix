package provider

import (
	"errors"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

func TestRulesParseFlowPayloadDomain(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		body    string
		count   int
		matches []string
		misses  []string
	}{
		{
			name:   "empty without trailing newline",
			body:   "payload: []",
			count:  0,
			misses: []string{"a.com"},
		},
		{
			name:   "empty with trailing newline",
			body:   "payload: []\n",
			count:  0,
			misses: []string{"a.com"},
		},
		{
			name:    "quoted flow list without trailing newline",
			body:    "payload: ['a.com', 'b.com']",
			count:   2,
			matches: []string{"a.com", "b.com"},
			misses:  []string{"c.com"},
		},
		{
			name:    "quoted flow list with trailing newline",
			body:    "payload: ['a.com', 'b.com']\n",
			count:   2,
			matches: []string{"a.com", "b.com"},
			misses:  []string{"c.com"},
		},
		{
			name:    "unquoted flow list with trailing newline",
			body:    "payload: [a.com, b.com]\n",
			count:   2,
			matches: []string{"a.com", "b.com"},
			misses:  []string{"c.com"},
		},
		{
			name:    "multiline flow list skipping empty entries",
			body:    "payload: [\n  'a.com',\n  '',\n  'b.com',\n]",
			count:   2,
			matches: []string{"a.com", "b.com"},
			misses:  []string{"c.com"},
		},
		{
			name:    "rules key flow list without trailing newline",
			body:    "rules: ['a.com', 'b.com']",
			count:   2,
			matches: []string{"a.com", "b.com"},
			misses:  []string{"c.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			strategy, err := rulesParse([]byte(tc.body), NewDomainStrategy(), P.YamlRule)
			if err != nil {
				t.Fatalf("rulesParse(%q) err = %v", tc.body, err)
			}
			if strategy.Count() != tc.count {
				t.Fatalf("count = %d, want %d", strategy.Count(), tc.count)
			}
			for _, host := range tc.matches {
				if !strategy.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}) {
					t.Errorf("expected %s to match", host)
				}
			}
			for _, host := range tc.misses {
				if strategy.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}) {
					t.Errorf("expected %s not to match", host)
				}
			}
		})
	}
}

func TestRulesParseFlowPayloadIPCIDR(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "without trailing newline",
			body: "payload: ['192.0.2.0/24', '198.51.100.0/24']",
		},
		{
			name: "with trailing newline",
			body: "payload: ['192.0.2.0/24', '198.51.100.0/24']\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			strategy, err := rulesParse([]byte(tc.body), NewIPCidrStrategy(), P.YamlRule)
			if err != nil {
				t.Fatalf("rulesParse(%q) err = %v", tc.body, err)
			}
			if strategy.Count() != 2 {
				t.Fatalf("count = %d, want 2", strategy.Count())
			}
			for _, ip := range []string{"192.0.2.1", "198.51.100.1"} {
				if !strategy.Match(&C.Metadata{DstIP: netip.MustParseAddr(ip)}, C.RuleMatchHelper{}) {
					t.Errorf("expected %s to match", ip)
				}
			}
			if strategy.Match(&C.Metadata{DstIP: netip.MustParseAddr("203.0.113.1")}, C.RuleMatchHelper{}) {
				t.Error("expected 203.0.113.1 not to match")
			}
		})
	}
}

func TestRulesParseFlowPayloadRejectsMissingKeys(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "other key without newline", body: "other: ['a.com']"},
		{name: "other key with newline", body: "other: ['a.com']\n"},
		{name: "comment only without newline", body: "# no payload key"},
		{name: "comment only with newline", body: "# no payload key\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := rulesParse([]byte(tc.body), NewDomainStrategy(), P.YamlRule); !errors.Is(err, ErrNoPayload) {
				t.Fatalf("rulesParse(%q) err = %v, want %v", tc.body, err, ErrNoPayload)
			}
		})
	}
}
