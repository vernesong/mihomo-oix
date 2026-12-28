package dns

import (
	"net"
	"net/netip"
	"slices"

	"github.com/metacubex/mihomo/component/resolver"
	icontext "github.com/metacubex/mihomo/context"
	"github.com/metacubex/mihomo/tunnel"

	D "github.com/miekg/dns"
)

// Only change client DNS replies. A router that intercepts IPv4 alone must
// return real direct IPv6 addresses, even in Fake-IP mode. Keep the normal
// resolver policy (including LAN names) and map only addresses we hand out.
func ipv6DirectHandler(r resolver.Resolver, mapper *ResolverEnhancer, normal handler) handler {
	real := func(h handler) handler {
		h = withNamesRefused(h)
		if mapper.useHosts {
			h = withHosts(nil)(h)
		}
		return h
	}
	raw := withResolver(r, true)
	lookup := real(raw)
	directLookup := lookup
	if rs, ok := r.(Resolvers); ok && rs.DirectResolver.Invalid() {
		// Even when direct-nameserver-follow-policy is off for outgoing
		// connections, explicit client policies such as LAN DNS take priority.
		direct := withResolver(rs.DirectResolver, true)
		directLookup = real(func(ctx *icontext.DNSContext, req *D.Msg) (*D.Msg, error) {
			if len(rs.matchPolicy(req)) != 0 {
				return raw(ctx, req)
			}
			return direct(ctx, req)
		})
	}
	aaaa := handler(func(ctx *icontext.DNSContext, req *D.Msg) (*D.Msg, error) {
		host := msgToDomain(req)
		direct, needIP := tunnel.DNSDirect(host, netip.Addr{})
		if !direct && !needIP {
			ctx.SetType(icontext.DNSTypeRaw)
			return handleMsgWithEmptyAnswer(req), nil
		}
		resolve := lookup
		if direct {
			resolve = directLookup
		}
		msg, err := resolve(ctx, req)
		// The user may have switched groups while the upstream was answering.
		if err == nil && msg != nil {
			filterIPv6(msg, host)
		}
		return msg, err
	})
	if mapper.mapping != nil {
		aaaa = withMapping(mapper)(aaaa)
	}
	return func(ctx *icontext.DNSContext, req *D.Msg) (*D.Msg, error) {
		if req.Question[0].Qtype == D.TypeAAAA {
			return aaaa(ctx, req)
		}
		msg, err := normal(ctx, req)
		if err == nil && msg != nil {
			filterIPv6(msg, msgToDomain(req))
		}
		return msg, err
	}
}

// HTTPS/SVCB hints and additional records can also supply an IPv6 address.
// Resolver replies are per request; leave the upstream cache intact.
func filterIPv6(msg *D.Msg, host string) {
	block := func(addr net.IP) bool {
		ip, ok := netip.AddrFromSlice(addr)
		if !ok || !ip.Is6() || ip.Is4In6() {
			return true
		}
		direct, _ := tunnel.DNSDirect(host, ip)
		return !direct
	}
	var changed bool
	remove := func(rr D.RR) bool {
		var svc *D.SVCB
		switch v := rr.(type) {
		case *D.AAAA:
			deny := block(v.AAAA)
			changed = changed || deny
			return deny
		case *D.HTTPS:
			svc = &v.SVCB
		case *D.SVCB:
			svc = v
		default:
			return false
		}
		for i, param := range svc.Value {
			hint, ok := param.(*D.SVCBIPv6Hint)
			if !ok {
				continue
			}
			before := len(hint.Hint)
			hint.Hint = slices.DeleteFunc(hint.Hint, block)
			if len(hint.Hint) == before {
				continue
			}
			changed = true
			if len(hint.Hint) == 0 {
				for _, p := range svc.Value {
					if m, ok := p.(*D.SVCBMandatory); ok && slices.Contains(m.Code, D.SVCB_IPV6HINT) {
						return true
					}
				}
				svc.Value = slices.Delete(svc.Value, i, i+1)
				break
			}
		}
		return false
	}
	msg.Answer = slices.DeleteFunc(msg.Answer, remove)
	msg.Ns = slices.DeleteFunc(msg.Ns, remove)
	msg.Extra = slices.DeleteFunc(msg.Extra, remove)
	if changed {
		msg.AuthenticatedData = false
		stale := func(rr D.RR) bool {
			sig, ok := rr.(*D.RRSIG)
			return ok && (sig.TypeCovered == D.TypeAAAA || sig.TypeCovered == D.TypeSVCB || sig.TypeCovered == D.TypeHTTPS)
		}
		msg.Answer = slices.DeleteFunc(msg.Answer, stale)
		msg.Ns = slices.DeleteFunc(msg.Ns, stale)
		msg.Extra = slices.DeleteFunc(msg.Extra, stale)
	}
}
