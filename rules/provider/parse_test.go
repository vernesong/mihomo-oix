package provider

import (
	"errors"
	"testing"

	P "github.com/metacubex/mihomo/constant/provider"
)

// A captive portal page or an empty answer in place of a rule set must not replace the
// rules (and their saved copy) with none.
func TestRulesParseRejectsNonRuleSets(t *testing.T) {
	newDomain := func() ruleStrategy { return NewDomainStrategy() }
	for _, c := range []struct {
		name   string
		format P.RuleFormat
		body   string
		want   error
	}{
		{"html with newline", P.YamlRule, "<html>\n<body>Please log in</body>\n</html>\n", ErrNoPayload},
		{"html without newline", P.YamlRule, "<html>\n<body>Please log in</body>\n</html>", ErrNoPayload},
		{"empty yaml", P.YamlRule, "", errEmptyRuleSet},
		{"blank text", P.TextRule, " \n\n", errEmptyRuleSet},
	} {
		if _, err := rulesParse([]byte(c.body), newDomain(), c.format); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}

	for _, c := range []struct {
		name   string
		format P.RuleFormat
		body   string
		count  int
	}{
		{"rules", P.YamlRule, "payload:\n  - '+.example.com'\n  - '+.example.org'\n", 2},
		{"declared empty", P.YamlRule, "payload: []\n", 0},
		{"comment only text", P.TextRule, "# nothing yet\n", 0},
		{"text rules", P.TextRule, "+.example.com\n", 1},
	} {
		strategy, err := rulesParse([]byte(c.body), newDomain(), c.format)
		if err != nil {
			t.Errorf("%s: err = %v", c.name, err)
		} else if strategy.Count() != c.count {
			t.Errorf("%s: %d rules, want %d", c.name, strategy.Count(), c.count)
		}
	}
}
