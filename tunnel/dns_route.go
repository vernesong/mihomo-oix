package tunnel

import (
	"net/netip"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

// DNSDirect checks the live routing policy without resolving a name, opening a
// connection or recording a rule hit. If an earlier rule needs an address, the
// DNS service must check again with each real answer, outside the config lock.
func DNSDirect(host string, ip netip.Addr) (direct, needIP bool) {
	configMux.RLock()
	defer configMux.RUnlock()

	metadata := &C.Metadata{Host: strings.ToLower(host), DstIP: ip, NetWork: C.InvalidNet, Type: -1}
	switch Mode() {
	case Direct:
		return true, false
	case Global:
		return dnsTarget(proxies["GLOBAL"], metadata) == C.Direct, false
	}

	return dnsRulesDirect(metadata, rules)
}

func dnsRulesDirect(metadata *C.Metadata, remaining []C.Rule) (direct, needIP bool) {
	helper := C.RuleMatchHelper{CheckPassRule: func(name string) bool {
		return dnsTarget(proxies[name], metadata) == C.PassRule
	}}
	for i, rule := range remaining {
		if wrapped, ok := rule.(C.RuleWrapper); ok {
			if wrapped.IsDisabled() {
				continue
			}
			rule = wrapped.Unwrap()
		}
		var checkNetwork bool
		switch rule.RuleType() {
		case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE, C.MATCH:
		case C.Network:
			checkNetwork = true
		case C.RuleSet:
			provider := ruleProviders[rule.Payload()]
			if provider == nil {
				continue
			}
			if !metadata.DstIP.IsValid() && provider.Behavior() != P.Domain {
				return false, true
			}
			checkNetwork = provider.Behavior() == P.Classical
		case C.IPCIDR, C.IPSuffix:
			// An IPv4 prefix cannot affect the answer to an AAAA query.
			if !metadata.DstIP.IsValid() {
				if !strings.Contains(rule.Payload(), ":") {
					continue
				}
				return false, true
			}
		case C.GEOIP, C.IPASN, C.AND, C.OR, C.NOT, C.SubRules:
			if !metadata.DstIP.IsValid() {
				return false, true
			}
			checkNetwork = rule.RuleType() != C.GEOIP && rule.RuleType() != C.IPASN
		default:
			// Ports, process and inbound metadata are unknown at DNS time.
			continue
		}
		// One DNS result serves both transports. Split the remaining walk
		// once, at the first rule that can test NETWORK (including nested rules).
		if checkNetwork && metadata.NetWork == C.InvalidNet {
			metadata.NetWork = C.TCP
			if direct, needIP := dnsRulesDirect(metadata, remaining[i:]); !direct {
				return false, needIP
			}
			metadata.NetWork = C.UDP
		}
		if matched, name := rule.Match(metadata, helper); matched {
			proxy := proxies[name]
			if proxy == nil {
				continue
			}
			target := dnsTarget(proxy, metadata)
			if target == C.Pass {
				continue
			}
			if metadata.NetWork == C.UDP && !proxy.SupportUDP() {
				continue
			}
			if target != C.Direct {
				return false, false
			}
			// TCP is direct. A group can disable UDP independently of its
			// selected node, so UDP may still need to match a later rule.
			if metadata.NetWork == C.InvalidNet && !proxy.SupportUDP() {
				metadata.NetWork = C.UDP
				continue
			}
			return true, false
		}
	}
	// The tunnel falls back to DIRECT when no rule matches.
	return dnsTarget(proxies["DIRECT"], metadata) == C.Direct, false
}

func dnsTarget(proxy C.Proxy, metadata *C.Metadata) C.AdapterType {
	for hops := 0; proxy != nil && hops < 16; hops++ {
		switch proxy.Type() {
		case C.Selector, C.URLTest, C.Fallback:
			proxy = proxy.Unwrap(metadata, false)
		case C.Direct, C.Compatible:
			if proxy.ProxyInfo().DialerProxy != "" {
				return C.Reject
			}
			return C.Direct
		default:
			// Do not trigger node selection for Smart or load balancing.
			return proxy.Type()
		}
	}
	return C.Reject
}
