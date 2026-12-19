package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	D "github.com/miekg/dns"
)

// waitUntilLateInSecond returns once the wall clock is within the last ~60ms of a second.
func waitUntilLateInSecond() {
	for {
		now := time.Now()
		into := now.Sub(now.Truncate(time.Second))
		if into >= 940*time.Millisecond && into < 990*time.Millisecond {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// A redir-host / fake-ip-filter client is handed an A record with TTL=1 (which is what the
// resolver itself emits for every stale cache hit, resolver.go setMsgTTL(msg, 1)). The IP->host
// mapping that routes the following connection must live at least that one second, although
// the LRU keeps expiries in whole seconds.
func TestMappingLivesAsLongAsTheAnswerTTL(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.77")
	newService := func(ttl uint32) (*Resolver, *ResolverEnhancer, *Service) {
		r := NewResolverFromClient(dnsClientFunc(func(_ context.Context, q *D.Msg) (*D.Msg, error) {
			reply := new(D.Msg)
			reply.SetReply(q)
			reply.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: ttl}, A: net.IP(ip.AsSlice())}}
			return reply, nil
		}))
		mapper := NewEnhancer(EnhancerConfig{EnhancedMode: C.DNSMapping})
		return r, mapper, NewService(r, mapper)
	}
	query := new(D.Msg)
	query.SetQuestion("app.example.", D.TypeA)

	t.Run("upstream TTL=1", func(t *testing.T) {
		_, mapper, service := newService(1)
		waitUntilLateInSecond()
		answered := time.Now()
		reply, err := service.ServeMsg(context.Background(), query)
		if err != nil || len(reply.Answer) != 1 || reply.Answer[0].Header().Ttl != 1 {
			t.Fatalf("reply=%v err=%v", reply, err)
		}
		time.Sleep(80 * time.Millisecond) // the client's SYN arrives 80ms after its DNS answer
		_, ok := mapper.FindHostByIP(ip)
		if !ok {
			t.Errorf("mapping gone %s after an answer that is valid for 1s", time.Since(answered).Round(time.Millisecond))
		}
	})

	t.Run("stale cache hit served with TTL=1", func(t *testing.T) {
		r, mapper, service := newService(300)
		if _, err := service.ServeMsg(context.Background(), query); err != nil {
			t.Fatal(err)
		}
		// let the cached answer expire, as it does 300s later
		cached, _, hit := r.cache.GetWithExpire(query.Question[0].String())
		if !hit {
			t.Fatal("not cached")
		}
		// keep the refresh from racing the assertion: the entry is stale again right after it
		// the stale hit starts a background refresh: let it fail at once and wait for it, so
		// it does not outlive the test
		refreshed := make(chan struct{}, 1)
		r.main = []dnsClient{dnsClientFunc(func(context.Context, *D.Msg) (*D.Msg, error) {
			select {
			case refreshed <- struct{}{}:
			default:
			}
			return nil, errors.New("upstream unavailable")
		})}
		defer func() {
			select {
			case <-refreshed:
			case <-time.After(5 * time.Second):
				t.Error("the background refresh did not run")
			}
			time.Sleep(10 * time.Millisecond) // its cache write follows the exchange
		}()
		r.cache.SetWithExpire(query.Question[0].String(), cached, time.Now().Add(-10*time.Second))
		mapper.mapping.Clear()

		waitUntilLateInSecond()
		answered := time.Now()
		reply, err := service.ServeMsg(context.Background(), query)
		if err != nil || len(reply.Answer) != 1 {
			t.Fatalf("reply=%v err=%v", reply, err)
		}
		if got := reply.Answer[0].Header().Ttl; got != 1 {
			t.Fatalf("stale answer TTL = %d, want 1", got)
		}
		time.Sleep(80 * time.Millisecond)
		_, ok := mapper.FindHostByIP(ip)
		if !ok {
			t.Errorf("mapping gone %s after a stale answer that is valid for 1s", time.Since(answered).Round(time.Millisecond))
		}
	})
}
