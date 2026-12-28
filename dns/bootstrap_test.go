package dns

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"

	"github.com/metacubex/tls"
	D "github.com/miekg/dns"
)

type bootstrapFallbackFixture struct {
	resolver.Resolver
	calls atomic.Int32
}

func (r *bootstrapFallbackFixture) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
}

func TestBootstrapUsesFixedResolverAndKeepsIPv6Answers(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "ipv4", true: "ipv6"}[ipv6], func(t *testing.T) {
			server := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
				r := new(D.Msg).SetReply(q)
				h := D.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: D.ClassINET, Ttl: 60}
				if ipv6 && h.Rrtype == D.TypeAAAA {
					r.Answer = []D.RR{&D.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
				}
				if !ipv6 && h.Rrtype == D.TypeA {
					r.Answer = []D.RR{&D.A{Hdr: h, A: net.ParseIP("192.0.2.1").To4()}}
				}
				_ = w.WriteMsg(r)
			})
			fallback := &bootstrapFallbackFixture{}
			b := NewBootstrapResolver([]string{server.Addr}, func() resolver.Resolver { return fallback })
			defer b.ResetConnection()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ips, err := b.LookupIP(ctx, "endpoint.fixture.test")
			if err != nil || len(ips) != 1 || ips[0].Is6() != ipv6 || fallback.calls.Load() != 0 {
				t.Fatalf("fixed bootstrap failed: err=%v count=%d fallback=%d", err, len(ips), fallback.calls.Load())
			}
		})
	}
}

func TestBootstrapRejectsUnusableRepliesBeforeCaching(t *testing.T) {
	for _, mode := range []string{"fake-ip", "wrong-question", "wrong-owner", "alias-loop", "wrong-family", "mixed-family", "negative-with-address"} {
		t.Run(mode, func(t *testing.T) {
			var healthy atomic.Bool
			upstream := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
				reply := managedAnswer(q, net.IPv4(192, 0, 2, 7))
				addIPv6 := mode == "mixed-family"
				if !healthy.Load() {
					switch mode {
					case "fake-ip", "mixed-family":
						reply = managedAnswer(q, net.IPv4(198, 18, 0, 1))
					case "wrong-question":
						reply.Question[0].Name = "other.fixture.test."
					case "wrong-owner":
						reply.Answer[0].Header().Name = "other.fixture.test."
					case "alias-loop":
						h := D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeCNAME, Class: D.ClassINET, Ttl: 60}
						reply.Answer = append(reply.Answer, &D.CNAME{Hdr: h, Target: h.Name})
					case "wrong-family":
						reply.Answer = nil
						addIPv6 = true
					case "negative-with-address":
						reply.Rcode = D.RcodeNameError
					}
				}
				if addIPv6 {
					h := D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: 60}
					reply.Answer = append(reply.Answer, &D.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")})
				}
				_ = w.WriteMsg(reply)
			})
			b := NewBootstrapResolver([]string{upstream.Addr}, nil)
			const name = "endpoint.fixture.test"
			if ips, err := b.LookupIPv4(t.Context(), name); err == nil {
				t.Fatalf("accepted unusable reply: %v", ips)
			}
			healthy.Store(true)
			ips, err := b.LookupIPv4(t.Context(), name)
			if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
				t.Fatalf("unusable reply blocked a valid answer: %v, %v", ips, err)
			}
		})
	}
}

func TestBootstrapFastNegativeCannotHideAnAddress(t *testing.T) {
	for _, code := range []int{D.RcodeSuccess, D.RcodeNameError} {
		empty := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
			_ = w.WriteMsg(new(D.Msg).SetRcode(q, code))
		})
		healthy := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
			time.Sleep(30 * time.Millisecond)
			_ = w.WriteMsg(managedAnswer(q, encryptedIP))
		})
		b := NewBootstrapResolver([]string{empty.Addr, healthy.Addr}, nil)
		ips, err := b.LookupIPv4(t.Context(), "endpoint.fixture.test")
		b.ResetConnection()
		if err != nil || len(ips) != 1 || ips[0].String() != encryptedIP.String() {
			t.Errorf("rcode=%d masked working endpoint: %v, %v", code, ips, err)
		}
	}
}

func TestBootstrapFollowsOnlyTheQuestionAliasChain(t *testing.T) {
	server := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
		cname := func(name, target string) D.RR {
			return &D.CNAME{Hdr: D.RR_Header{Name: name, Rrtype: D.TypeCNAME, Class: D.ClassINET, Ttl: 60}, Target: target}
		}
		reply := managedAnswer(q, net.IPv4(192, 0, 2, 7))
		reply.Answer[0].Header().Name = "edge.fixture.test."
		reply.Answer = append(reply.Answer,
			cname("alias.fixture.test.", "EDGE.fixture.test."),
			&D.A{Hdr: D.RR_Header{Name: "other.fixture.test.", Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 8)},
			cname(q.Question[0].Name, "alias.fixture.test."))
		_ = w.WriteMsg(reply)
	})
	b := NewBootstrapResolver([]string{server.Addr}, nil)
	ips, err := b.LookupIPv4(t.Context(), "endpoint.fixture.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
		t.Fatalf("alias chain returned %v, %v", ips, err)
	}
}

func TestResolverDualStackWaitBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := dnsClientFunc(func(_ context.Context, q *D.Msg) (*D.Msg, error) {
			reply := new(D.Msg).SetReply(q)
			if q.Question[0].Qtype == D.TypeAAAA {
				time.Sleep(200 * time.Millisecond)
				h := D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: 60}
				reply.Answer = []D.RR{&D.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
			}
			return reply, nil
		})
		const host = "ipv6-only.fixture.test"
		r := NewResolverFromClient(client)
		r.ipv6Timeout = 50 * time.Millisecond
		start := time.Now()
		if ips, err := r.LookupIP(t.Context(), host); !errors.Is(err, resolver.ErrIPNotFound) || len(ips) != 0 || time.Since(start) != r.ipv6Timeout {
			t.Errorf("ordinary lookup after %s: %v, %v", time.Since(start), ips, err)
		}
		if ips, err := r.LookupIPPrimaryIPv4(t.Context(), host); err != nil || len(ips) != 1 || !ips[0].Is6() {
			t.Errorf("IPv4-preferred lookup lost the only address: %v, %v", ips, err)
		}
		fallback := &bootstrapFallbackFixture{}
		b := NewBootstrapResolver(nil, func() resolver.Resolver { return fallback }).(*bootstrapResolver)
		b.Resolver.(*Resolver).main = []dnsClient{client}
		ips, err := b.LookupIP(t.Context(), host)
		if err != nil || len(ips) != 1 || !ips[0].Is6() || fallback.calls.Load() != 0 {
			t.Errorf("fixed lookup: %v, %v; system calls=%d", ips, err, fallback.calls.Load())
		}
	})
}

func TestManagedAndBootstrapDoNotBlockIPv6OnSilentIPv4(t *testing.T) {
	for _, bootstrap := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			client := dnsClientFunc(func(ctx context.Context, q *D.Msg) (*D.Msg, error) {
				if q.Question[0].Qtype == D.TypeA {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				reply := new(D.Msg).SetReply(q)
				reply.Answer = []D.RR{&D.AAAA{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")}}
				return reply, nil
			})
			host := "endpoint.fixture.test"
			r := NewResolverFromClient(client)
			if bootstrap {
				r.bootstrap = true
			} else {
				host = "node.zone.example"
				useManagedDNSClient(t, client)
				r = NewResolver(Config{IPv6: true}).Resolver
			}
			r.ipv6Timeout = 100 * time.Millisecond
			start := time.Now()
			ips, err := r.LookupIP(t.Context(), host)
			if err != nil || len(ips) != 1 || !ips[0].Is6() || time.Since(start) != r.ipv6Timeout {
				t.Errorf("bootstrap=%v IPv6 after %v: %v, %v", bootstrap, time.Since(start), ips, err)
			}
			// Let the shared A lookup finish on its own deadline.
			time.Sleep(resolver.DefaultDNSTimeout)
		})
	}
}

func TestBootstrapBoundsSharedNetworkWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewBootstrapResolver(nil, nil).(*bootstrapResolver)
		start := time.Now()
		var calls atomic.Int32
		b.Resolver.(*Resolver).main = []dnsClient{dnsClientFunc(func(ctx context.Context, _ *D.Msg) (*D.Msg, error) {
			calls.Add(1)
			<-ctx.Done()
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Errorf("fixed resolver still running after %s", elapsed)
			}
			return nil, ctx.Err()
		})}
		if _, err := b.LookupIPv4(t.Context(), "silent.fixture.test"); err == nil {
			t.Fatal("silent upstream returned an answer")
		}
		// Advance the fake clock through any detached ordinary DNS retries.
		time.Sleep(3 * resolver.DefaultDNSTimeout)
		if calls.Load() != 1 {
			t.Fatalf("got %d attempts for one timed out bootstrap", calls.Load())
		}
	})
}

func TestBootstrapTCPRetryClosesOnCancellation(t *testing.T) {
	upstream := newTestDNSUpstream(t, func(w D.ResponseWriter, q *D.Msg) {
		reply := new(D.Msg).SetReply(q)
		reply.Truncated = true
		_ = w.WriteMsg(reply)
	})
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	c := newClient(upstream.Addr, "udp", dialer.NetDialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" && addr == upstream.Addr {
			return local, nil
		}
		return dialer.DialIPContext(ctx, network, addr)
	}))
	checkCanceledDNSStream(t, c, peer)
}

func TestDoTCancellationClosesInFlightConnection(t *testing.T) {
	const host = "endpoint.fixture.test"
	cert, roots, _ := testCertificate(t, host)
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	client := newDoTClient(host+":853", dialer.NetDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		t.Error("canceled exchange tried to redial")
		return nil, context.Canceled
	}), nil)
	defer client.Close()
	client.connections.PushBack(tls.Client(local, &tls.Config{ServerName: host, RootCAs: roots}))
	server := stdtls.Server(peer, &stdtls.Config{Certificates: []stdtls.Certificate{cert}, SessionTicketsDisabled: true})
	checkCanceledDNSStream(t, client, server)
}

func checkCanceledDNSStream(t *testing.T, c dnsClient, peer net.Conn) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.ExchangeContext(ctx, new(D.Msg).SetQuestion("endpoint.fixture.test.", D.TypeA))
		done <- err
	}()
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := (&D.Conn{Conn: peer}).ReadMsg(); err != nil {
		t.Fatalf("missing stream query: %v", err)
	}
	cancel()
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("cancel left the DNS stream open: %v", err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("exchange returned %v", err)
	}
}

func TestBootstrapFallsBackAfterFakeIPAnswer(t *testing.T) {
	fallback := &bootstrapFallbackFixture{}
	b := &bootstrapResolver{
		Resolver: lookupStub{ips: []netip.Addr{netip.MustParseAddr("198.18.0.1")}},
		system:   func() resolver.Resolver { return fallback },
	}
	ips, err := b.LookupIP(t.Context(), "endpoint.fixture.test")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.9") || fallback.calls.Load() != 1 {
		t.Fatalf("ips=%v err=%v system lookups=%d", ips, err, fallback.calls.Load())
	}
}

func TestBootstrapFallbackCannotOutliveCaller(t *testing.T) {
	fallback := &bootstrapFallbackFixture{}
	b := NewBootstrapResolver(nil, func() resolver.Resolver { return fallback })
	defer b.ResetConnection()
	if ips, err := b.LookupIP(context.Background(), "endpoint.fixture.test"); err != nil || len(ips) != 1 || fallback.calls.Load() != 1 {
		t.Fatal("system fallback was not used after fixed bootstrap failed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.LookupIP(ctx, "cancelled.fixture.test"); err == nil || fallback.calls.Load() != 1 {
		t.Fatal("cancelled lookup reached the system fallback")
	}
}

// A caller with a second to spare, as the recovery fetch gives each API host,
// still reaches the system resolver when the fixed servers stay silent.
func TestBootstrapLeavesTimeForTheSystemResolver(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	fallback := &bootstrapFallbackFixture{}
	b := NewBootstrapResolver([]string{silent.LocalAddr().String()}, func() resolver.Resolver { return fallback })
	defer b.ResetConnection()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	ips, err := b.LookupIP(ctx, "api.fixture.test")
	if err != nil || len(ips) != 1 || fallback.calls.Load() != 1 {
		t.Fatalf("ips = %v, err = %v, system lookups = %d", ips, err, fallback.calls.Load())
	}
	if elapsed := time.Since(started); elapsed < 400*time.Millisecond || elapsed > 900*time.Millisecond {
		t.Fatalf("the fixed servers held a one-second lookup for %v", elapsed)
	}
}

type bootstrapClearClient struct {
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (c *bootstrapClearClient) Address() string  { return "bootstrap-clear-fixture" }
func (c *bootstrapClearClient) ResetConnection() {}
func (c *bootstrapClearClient) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	call := c.calls.Add(1)
	if call == 1 {
		close(c.entered)
		select {
		case <-c.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	reply := new(D.Msg).SetReply(q)
	reply.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(call))}}
	return reply, nil
}

func TestBootstrapClearDoesNotJoinOrCachePreClearQueries(t *testing.T) {
	client := &bootstrapClearClient{entered: make(chan struct{}), release: make(chan struct{})}
	r := NewResolverFromClient(client)
	b := &bootstrapResolver{Resolver: r}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	old := make(chan error, 1)
	go func() { _, err := b.LookupIPv4(ctx, "network-switch.fixture.test"); old <- err }()
	select {
	case <-client.entered:
	case <-ctx.Done():
		t.Fatal("old bootstrap query did not start")
	}
	b.ClearCache()
	b.ResetConnection()
	freshCtx, freshCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	fresh, err := b.LookupIPv4(freshCtx, "network-switch.fixture.test")
	freshCancel()
	if err != nil || len(fresh) != 1 || fresh[0].String() != "192.0.2.2" {
		t.Errorf("new bootstrap query joined the old exchange: %v %v", fresh, err)
	}
	b.ClearCache()
	close(client.release)
	if err := <-old; err != nil {
		t.Fatal(err)
	}
	q := new(D.Msg).SetQuestion("network-switch.fixture.test.", D.TypeA)
	if _, _, hit := getMsgFromCache(r.cache, q.Question[0]); hit {
		t.Error("old bootstrap query restored the cleared cache")
	}
	fresh, err = b.LookupIPv4(ctx, "network-switch.fixture.test")
	if err != nil || len(fresh) != 1 || fresh[0].String() != "192.0.2.3" {
		t.Fatalf("cleared bootstrap did not remain reusable: %v %v", fresh, err)
	}
}
