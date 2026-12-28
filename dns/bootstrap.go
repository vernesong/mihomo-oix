package dns

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

const bootstrapTimeout = time.Second

// Reject unusable replies before they win the upstream race and enter the cache.
// Mixed answers and cached addresses are filtered again against the current pool.
type bootstrapClient struct{ *client }

func (c bootstrapClient) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	reply, err := c.client.ExchangeContext(ctx, q)
	if err != nil {
		return nil, err
	}
	if !acceptOIXReply(q, reply, true) || isNegativeResponse(reply, q.Question[0]) {
		return nil, resolver.ErrIPNotFound
	}
	return reply, nil
}

// msgToIP collects both families. Filter before the race, caching and marking
// addresses. Only a genuine negative may stop managed address recovery.
func acceptOIXReply(q, reply *D.Msg, bootstrap bool) bool {
	if !oixRepliesTo(q, reply) {
		return false
	}
	question := q.Question[0]
	if question.Qtype != D.TypeA && question.Qtype != D.TypeAAAA && question.Qtype != D.TypeHTTPS {
		return true
	}
	owner := oixAnswerName(question, reply.Answer)
	if owner == "" {
		return false
	}
	if question.Qtype == D.TypeHTTPS {
		had := false
		usable := false
		reply.Answer = slices.DeleteFunc(reply.Answer, func(rr D.RR) bool {
			h := rr.Header()
			if h.Rrtype != D.TypeHTTPS {
				return h.Rrtype == D.TypeA || h.Rrtype == D.TypeAAAA
			}
			if reply.Rcode != D.RcodeSuccess {
				return true
			}
			had = true
			if h.Class != question.Qclass || D.CanonicalName(h.Name) != owner {
				return true
			}
			usable = true
			return false
		})
		return usable || !had
	}
	var hadAddress, matched, usable bool
	reply.Answer = slices.DeleteFunc(reply.Answer, func(rr D.RR) bool {
		h := rr.Header()
		if h.Rrtype != D.TypeA && h.Rrtype != D.TypeAAAA {
			return false
		}
		hadAddress = true
		if reply.Rcode != D.RcodeSuccess || h.Rrtype != question.Qtype || h.Class != question.Qclass {
			return true
		}
		matched = true
		ip := rrIP(rr)
		if !ip.IsValid() || isOIXTunnelIP(ip) || D.CanonicalName(h.Name) != owner {
			return true
		}
		usable = true
		return false
	})
	return usable || !hadAddress || (!bootstrap && !matched)
}

// CNAME records need not precede the addresses they refer to.
func oixAnswerName(q D.Question, answers []D.RR) string {
	aliases := make(map[string]string)
	for _, rr := range answers {
		if alias, ok := rr.(*D.CNAME); ok && alias.Hdr.Class == q.Qclass {
			name, target := D.CanonicalName(alias.Hdr.Name), D.CanonicalName(alias.Target)
			if other, found := aliases[name]; found && other != target {
				return ""
			}
			aliases[name] = target
		}
	}
	name := D.CanonicalName(q.Name)
	for range len(aliases) + 1 {
		target, ok := aliases[name]
		if !ok {
			return name
		}
		name = target
	}
	return "" // alias loop
}

// NewBootstrapResolver queries fixed IPs directly. A nil system callback
// forbids fallback and gives the fixed servers up to one second.
func NewBootstrapResolver(servers []string, system func() resolver.Resolver) resolver.Resolver {
	r := &Resolver{
		bootstrap: true,
		ipv6:      true,
		cache:     Config{}.newCache(),
		main:      make([]dnsClient, 0, len(servers)),
	}
	for _, server := range servers {
		r.main = append(r.main, bootstrapClient{newClient(server, "udp", dialer.NetDialerFunc(dialer.DialIPContext))})
	}
	return &bootstrapResolver{Resolver: r, system: system}
}

type bootstrapResolver struct {
	resolver.Resolver
	system func() resolver.Resolver
}

func (b *bootstrapResolver) lookup(ctx context.Context, host string, family int) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lookup := func(r resolver.Resolver, ctx context.Context) ([]netip.Addr, error) {
		var ips []netip.Addr
		var err error
		switch family {
		case 4:
			ips, err = r.LookupIPv4(ctx, host)
		case 6:
			ips, err = r.LookupIPv6(ctx, host)
		default:
			ips, err = r.LookupIP(ctx, host)
		}
		if err == nil {
			ips = usableBootstrapAddresses(ips)
			if len(ips) == 0 {
				err = resolver.ErrIPNotFound
			}
		}
		return ips, err
	}
	// Reserve time for the system resolver only when it is allowed.
	limit := bootstrapTimeout
	if deadline, ok := ctx.Deadline(); ok && b.system != nil {
		limit = min(limit, time.Until(deadline)/2)
	}
	primary, cancel := context.WithTimeout(ctx, limit)
	ips, err := lookup(b.Resolver, primary)
	cancel()
	if err == nil {
		return ips, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if b.system != nil {
		if fallback := b.system(); fallback != nil && fallback != b {
			return lookup(fallback, ctx)
		}
	}
	return ips, err
}

func (b *bootstrapResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, 0)
}

func (b *bootstrapResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, 4)
}

func (b *bootstrapResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, 6)
}
