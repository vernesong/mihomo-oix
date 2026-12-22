package dns

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/rules/wrapper"
	"github.com/metacubex/mihomo/tunnel"

	D "github.com/miekg/dns"
)

type dnsRouteProxy struct {
	C.Proxy
	kind       C.AdapterType
	next       C.Proxy
	disableUDP bool
}

func (p *dnsRouteProxy) SupportUDP() bool       { return !p.disableUDP }
func (p *dnsRouteProxy) Type() C.AdapterType    { return p.kind }
func (p *dnsRouteProxy) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{} }
func (p *dnsRouteProxy) Unwrap(_ *C.Metadata, touch bool) C.Proxy {
	if touch || p.kind != C.Selector {
		panic("unexpected node selection")
	}
	return p.next
}

func TestIPv6DirectOnly(t *testing.T) {
	oldRules, oldRP, oldMode := tunnel.Rules(), tunnel.RuleProviders(), tunnel.Mode()
	oldProxies, oldProviders, oldHosts := tunnel.Proxies(), tunnel.Providers(), resolver.DefaultHosts
	t.Cleanup(func() {
		tunnel.SetMode(oldMode)
		tunnel.UpdateRules(oldRules, nil, oldRP)
		tunnel.UpdateProxies(oldProxies, oldProviders)
		resolver.DefaultHosts = oldHosts
	})
	direct, proxy := &dnsRouteProxy{kind: C.Direct}, &dnsRouteProxy{kind: C.Smart}
	group := &dnsRouteProxy{kind: C.Selector, next: direct}
	tunnel.SetMode(tunnel.Rule)
	tunnel.UpdateProxies(map[string]C.Proxy{
		"DIRECT": direct, "Proxy": proxy, "GLOBAL": group, "NAS": group, "REJECT": &dnsRouteProxy{kind: C.Reject},
	}, nil)
	nas := wrapper.NewRuleWrapper(common.NewDomainSuffix("home.arpa", "NAS"))
	cidr, err := common.NewIPCIDR("fd00::/8", "DIRECT", common.WithIPCIDRNoResolve(true))
	if err != nil {
		t.Fatal(err)
	}
	v4, err := common.NewIPCIDR("10.0.0.0/8", "DIRECT", common.WithIPCIDRNoResolve(true))
	if err != nil {
		t.Fatal(err)
	}
	tunnel.UpdateRules([]C.Rule{
		v4, nas, common.NewDomain("blocked.test", "REJECT"), common.NewDomain("proxy.test", "Proxy"), cidr, common.NewMatch("Proxy"),
	}, nil, nil)

	lan := netip.MustParseAddr("fd00::ab")
	public := netip.MustParseAddr("2001:db8::99")
	hosts := trie.New[resolver.HostValue]()
	for _, host := range []string{"local.home.arpa", "blocked.test"} {
		if err := hosts.Insert(host, resolver.HostValue{IPs: []netip.Addr{public}}); err != nil {
			t.Fatal(err)
		}
	}
	resolver.DefaultHosts = resolver.NewHosts(hosts)
	var calls atomic.Int32
	upstream := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
		calls.Add(1)
		reply := new(D.Msg).SetReply(q)
		h := D.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: D.ClassINET, Ttl: 60}
		switch h.Rrtype {
		case D.TypeAAAA:
			reply.Answer = []D.RR{&D.AAAA{Hdr: h, AAAA: lan.AsSlice()}, &D.AAAA{Hdr: h, AAAA: public.AsSlice()}}
		case D.TypeA:
			reply.Answer = []D.RR{&D.A{Hdr: h, A: net.IPv4(192, 0, 2, 1)}}
		case D.TypeHTTPS:
			reply.Answer = []D.RR{&D.HTTPS{SVCB: D.SVCB{Hdr: h, Priority: 1, Target: ".", Value: []D.SVCBKeyValue{
				&D.SVCBAlpn{Alpn: []string{"h2"}}, &D.SVCBIPv6Hint{Hint: []net.IP{public.AsSlice()}},
			}}}}
			h.Rrtype = D.TypeAAAA
			reply.Extra = []D.RR{&D.AAAA{Hdr: h, AAAA: public.AsSlice()}}
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})
	r := NewResolver(Config{Main: []NameServer{upstream}})
	config := EnhancerConfig{UseHosts: true, IPv6DirectOnly: true, EnhancedMode: C.DNSMapping}
	mapper := NewEnhancer(config)
	service := NewService(r, mapper)
	query := func(host string, kind uint16, count int) *D.Msg {
		t.Helper()
		req := new(D.Msg).SetQuestion(D.Fqdn(host), kind)
		msg, err := service.ServeMsg(t.Context(), req)
		if err != nil || msg.Id != req.Id || msg.Rcode != D.RcodeSuccess || len(msg.Answer) != count {
			t.Fatalf("%s %s want %d answers, got %v, %v", host, D.Type(kind), count, msg, err)
		}
		return msg
	}
	query("proxy.test", D.TypeAAAA, 0)
	query("blocked.test", D.TypeAAAA, 0)
	if calls.Load() != 0 {
		t.Fatal("queried an upstream for a proxy or rejected domain")
	}
	msg := query("mixed.test", D.TypeAAAA, 1)
	if msgToIP(msg)[0] != lan {
		t.Fatal(msg)
	}
	if _, ok := mapper.FindHostByIP(public); ok {
		t.Fatal("mapped an address withheld from the client")
	}
	if host, ok := mapper.FindHostByIP(lan); !ok || host != "mixed.test" {
		t.Fatal("missing direct mapping")
	}
	query("proxy.test", D.TypeA, 1)
	msg = query("proxy.test", D.TypeHTTPS, 1)
	if len(msg.Extra) != 0 || len(msg.Answer[0].(*D.HTTPS).Value) != 1 {
		t.Fatal(msg)
	}
	query("local.home.arpa", D.TypeAAAA, 1)
	if msg := query("NaS.Home.Arpa", D.TypeAAAA, 2); msg.Question[0].Name != "NaS.Home.Arpa." {
		t.Fatal("changed question case")
	}
	if host, ok := mapper.FindHostByIP(public); !ok || host != "nas.home.arpa" {
		t.Fatal("IPv6 mapping must match the normalized rule host")
	}
	group.next = proxy
	query("NaS.Home.Arpa", D.TypeAAAA, 0)
	if nas.HitCount() != 0 || nas.MissCount() != 0 {
		t.Fatal("DNS altered rule statistics")
	}
	group.next = direct
	nas.SetDisabled(true)
	query("NaS.Home.Arpa", D.TypeAAAA, 1)
	nas.SetDisabled(false)
	tunnel.SetMode(tunnel.Global)
	query("proxy.test", D.TypeAAAA, 2)
	group.next = proxy
	query("local.home.arpa", D.TypeAAAA, 0)
	tunnel.SetMode(tunnel.Direct)
	query("mixed.test", D.TypeAAAA, 2)
	if len(query("proxy.test", D.TypeHTTPS, 1).Answer[0].(*D.HTTPS).Value) != 2 {
		t.Fatal("modified cached HTTPS response")
	}
	tunnel.SetMode(tunnel.Rule)
	group.next = direct

	config.EnhancedMode = C.DNSFakeIP
	config.FakeIPSkipper = &fakeip.Skipper{}
	pool := func(prefix string) *fakeip.Pool {
		p, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix(prefix), Size: 8})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	config.FakeIPPool = pool("198.18.0.1/16")
	config.FakeIPPool6 = pool("fdfe:2333:fa6e::1/64")
	for _, disabled := range []bool{false, true} {
		config.FakeIPDisableMapping = disabled
		mapper = NewEnhancer(config)
		service = NewService(r, mapper)
		query("NAS.home.arpa", D.TypeAAAA, 2)
		if host, ok := mapper.FindHostByIP(lan); ok == disabled || (ok && host != "nas.home.arpa") {
			t.Fatalf("disable mapping = %v, direct AAAA mapping = %q, %v", disabled, host, ok)
		}
	}
	config.FakeIPDisableMapping = false
	for _, dual := range []bool{false, true} {
		config.IPv6 = dual
		config.IPv6DirectOnly = true
		service = NewService(r, NewEnhancer(config))
		query("proxy.test", D.TypeAAAA, 0)
		if msgToIP(query("nas.home.arpa", D.TypeAAAA, 2))[0] != lan {
			t.Fatal("expected real IPv6")
		}
		if !config.FakeIPPool.IPNet().Contains(msgToIP(query("proxy.test", D.TypeA, 1))[0]) {
			t.Fatal("lost IPv4 Fake-IP")
		}
		config.IPv6DirectOnly = false
		service = NewService(r, NewEnhancer(config))
		if dual {
			if !config.FakeIPPool6.IPNet().Contains(msgToIP(query("proxy.test", D.TypeAAAA, 1))[0]) {
				t.Fatal("lost IPv6 Fake-IP")
			}
		} else {
			query("nas.home.arpa", D.TypeAAAA, 0)
		}
	}
}

func TestIPv6DirectLookupAndPolicyChanges(t *testing.T) {
	oldMode, oldProxies, oldProviders := tunnel.Mode(), tunnel.Proxies(), tunnel.Providers()
	t.Cleanup(func() {
		tunnel.SetMode(oldMode)
		tunnel.UpdateProxies(oldProxies, oldProviders)
	})
	tunnel.SetMode(tunnel.Direct)
	tunnel.UpdateProxies(map[string]C.Proxy{"GLOBAL": &dnsRouteProxy{kind: C.Smart}}, nil)
	upstream := func(ip string) NameServer {
		return newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
			reply := new(D.Msg).SetReply(q)
			if q.Question[0].Name == "switch.test." {
				tunnel.SetMode(tunnel.Global)
			}
			if ip != "" {
				h := D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: 60}
				reply.Answer = []D.RR{&D.AAAA{Hdr: h, AAAA: net.ParseIP(ip)}}
			}
			if err := w.WriteMsg(reply); err != nil {
				t.Error(err)
			}
		})
	}
	r := NewResolver(Config{
		Main: []NameServer{upstream("")}, DirectServer: []NameServer{upstream("2001:db8::55")},
		Policy: []Policy{{Domain: "+.lan", NameServers: []NameServer{upstream("fd00::6")}}},
	})
	mapper := NewEnhancer(EnhancerConfig{IPv6DirectOnly: true, EnhancedMode: C.DNSMapping})
	service := NewService(r, mapper)
	for _, tc := range []struct{ host, want string }{
		{"nas.lan.", "fd00::6"}, {"nas.example.", "2001:db8::55"}, {"switch.test.", ""},
	} {
		req := new(D.Msg).SetQuestion(tc.host, D.TypeAAAA)
		resp, err := service.ServeMsg(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if ips := msgToIP(resp); len(ips) > 0 {
			got = ips[0].String()
		}
		if resp.Rcode != D.RcodeSuccess || got != tc.want {
			t.Fatalf("%s want %q, got %v", tc.host, tc.want, resp)
		}
	}
	if host, _ := mapper.FindHostByIP(netip.MustParseAddr("2001:db8::55")); host != "nas.example" {
		t.Fatalf("withheld reply overwrote mapping: %s", host)
	}
}

func TestIPv6DirectNetworkRules(t *testing.T) {
	oldRules, oldRP, oldMode := tunnel.Rules(), tunnel.RuleProviders(), tunnel.Mode()
	oldProxies, oldProviders := tunnel.Proxies(), tunnel.Providers()
	t.Cleanup(func() {
		tunnel.SetMode(oldMode)
		tunnel.UpdateRules(oldRules, nil, oldRP)
		tunnel.UpdateProxies(oldProxies, oldProviders)
	})
	tunnel.SetMode(tunnel.Rule)
	tunnel.UpdateProxies(map[string]C.Proxy{
		"DIRECT": &dnsRouteProxy{kind: C.Direct}, "Proxy": &dnsRouteProxy{kind: C.Socks5},
	}, nil)
	for _, tc := range []struct {
		tcp, udp string
		want     bool
	}{
		{"DIRECT", "DIRECT", true}, {"Proxy", "DIRECT", false}, {"DIRECT", "Proxy", false}, {"Proxy", "Proxy", false},
	} {
		tcp, err := common.NewNetworkType("tcp", tc.tcp)
		if err != nil {
			t.Fatal(err)
		}
		udp, err := common.NewNetworkType("udp", tc.udp)
		if err != nil {
			t.Fatal(err)
		}
		tunnel.UpdateRules([]C.Rule{tcp, udp, common.NewMatch("DIRECT")}, nil, nil)
		if direct, needIP := tunnel.DNSDirect("nas.example", netip.Addr{}); direct != tc.want || needIP {
			t.Fatalf("TCP %s UDP %s: got direct=%v, needIP=%v", tc.tcp, tc.udp, direct, needIP)
		}
		andTCP, err := rules.ParseRule("AND", "((DOMAIN,nas.example),(NETWORK,TCP))", tc.tcp, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		andUDP, err := rules.ParseRule("AND", "((DOMAIN,nas.example),(NETWORK,UDP))", tc.udp, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		tunnel.UpdateRules([]C.Rule{andTCP, andUDP, common.NewMatch("DIRECT")}, nil, nil)
		if direct, _ := tunnel.DNSDirect("nas.example", netip.MustParseAddr("fd00::1")); direct != tc.want {
			t.Fatalf("nested TCP %s UDP %s: got direct=%v", tc.tcp, tc.udp, direct)
		}
	}
}

func TestIPv6DirectUDPFallthrough(t *testing.T) {
	oldMode := tunnel.Mode()
	defer tunnel.SetMode(oldMode)
	tunnel.SetMode(tunnel.Rule)
	direct := &dnsRouteProxy{kind: C.Direct}
	oldProxies, oldProviders := tunnel.UpdateProxies(map[string]C.Proxy{
		"DIRECT":     direct,
		"Group":      &dnsRouteProxy{kind: C.Selector, next: direct, disableUDP: true},
		"HTTP":       &dnsRouteProxy{kind: C.Http, disableUDP: true},
		"REJECT":     &dnsRouteProxy{kind: C.Reject},
		"COMPATIBLE": &dnsRouteProxy{kind: C.Compatible},
	}, nil)
	defer tunnel.UpdateProxies(oldProxies, oldProviders)
	udp, err := common.NewNetworkType("udp", "HTTP")
	if err != nil {
		t.Fatal(err)
	}
	oldRules, oldSubRules, oldRP := tunnel.UpdateRules(nil, nil, nil)
	defer tunnel.UpdateRules(oldRules, oldSubRules, oldRP)
	for _, tc := range []struct {
		first C.Rule
		last  string
		want  bool
	}{
		{common.NewDomain("nas.example", "Group"), "REJECT", false},
		{common.NewDomain("nas.example", "Group"), "DIRECT", true},
		{udp, "DIRECT", true},
		{common.NewMatch("COMPATIBLE"), "REJECT", true},
		{common.NewMatch("HTTP"), "DIRECT", false},
	} {
		tunnel.UpdateRules([]C.Rule{tc.first, common.NewMatch(tc.last)}, nil, nil)
		if got, needIP := tunnel.DNSDirect("nas.example", netip.Addr{}); got != tc.want || needIP {
			t.Errorf("%v then %s: got direct=%v needIP=%v, want direct=%v", tc.first.Adapter(), tc.last, got, needIP, tc.want)
		}
	}
}
