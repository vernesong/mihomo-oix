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
	if !oixRepliesTo(q, reply) {
		return nil, resolver.ErrIPNotFound
	}
	// msgToIP collects both families. Keep only addresses answering this
	// question, without turning a genuine negative answer into a failure.
	question := q.Question[0]
	if question.Qtype == D.TypeA || question.Qtype == D.TypeAAAA {
		owner := bootstrapAnswerName(question, reply.Answer)
		if owner == "" {
			return nil, resolver.ErrIPNotFound
		}
		hadAddress := false
		reply.Answer = slices.DeleteFunc(reply.Answer, func(rr D.RR) bool {
			h := rr.Header()
			if h.Rrtype != D.TypeA && h.Rrtype != D.TypeAAAA {
				return false
			}
			hadAddress = true
			return h.Rrtype != question.Qtype || h.Class != question.Qclass || D.CanonicalName(h.Name) != owner
		})
		if hadAddress && (reply.Rcode != D.RcodeSuccess || len(usableBootstrapAddresses(msgToIP(reply))) == 0) {
			return nil, resolver.ErrIPNotFound
		}
	}
	return reply, nil
}

// CNAME records need not precede the addresses they refer to.
func bootstrapAnswerName(q D.Question, answers []D.RR) string {
	aliases := make(map[string]string)
	for _, rr := range answers {
		if alias, ok := rr.(*D.CNAME); ok && alias.Hdr.Class == q.Qclass {
			aliases[D.CanonicalName(alias.Hdr.Name)] = D.CanonicalName(alias.Target)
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
