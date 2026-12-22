package dialer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
)

func TestDialIPContextPinsTargetAndKeepsSocketHook(t *testing.T) {
	tree := trie.New[resolver.HostValue]()
	override, err := resolver.NewHostValue([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.Insert("127.0.0.2", override); err != nil {
		t.Fatal(err)
	}
	previous := resolver.DefaultHosts
	defer func() { resolver.DefaultHosts = previous }()
	resolver.DefaultHosts = resolver.NewHosts(tree)
	hook := DefaultSocketHook
	defer func() { DefaultSocketHook = hook }()
	stop := errors.New("stop before connect")
	var got string
	DefaultSocketHook = func(_, address string, _ syscall.RawConn) error {
		got = address
		return stop
	}
	for _, network := range []string{"tcp", "udp"} {
		const target = "127.0.0.2:1053"
		if _, err := DialContext(t.Context(), network, target); !errors.Is(err, stop) || got != "127.0.0.1:1053" {
			t.Fatalf("ordinary %s target=%s err=%v", network, got, err)
		}
		if _, err := DialIPContext(t.Context(), network, target); !errors.Is(err, stop) || got != target {
			t.Fatalf("pinned %s target=%s err=%v", network, got, err)
		}
	}
	if _, err := DialIPContext(t.Context(), "unix", "127.0.0.1:53"); !errors.Is(err, ErrorInvalidedNetworkStack) {
		t.Fatalf("non-IP network: %v", err)
	}
	if _, err := DialIPContext(t.Context(), "tcp", "example.invalid:853"); err == nil || errors.Is(err, stop) {
		t.Fatal("a non-literal address reached the socket hook")
	}
}

func TestDestinationCheckPreservesFallback(t *testing.T) {
	first := netip.MustParseAddr("127.0.0.1")
	next := netip.MustParseAddr("192.0.2.44")
	calls := 0
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	opt := applyOptions(WithDestinationCheck(func(ip netip.Addr) error {
		if ip == first {
			return errors.New("local")
		}
		return nil
	}), WithNetDialer(NetDialerFunc(func(_ context.Context, _, address string) (net.Conn, error) {
		calls++
		if address != "192.0.2.44:443" {
			t.Fatalf("unexpected dial to %s", address)
		}
		return client, nil
	})))
	conn, err := serialDialContext(t.Context(), "tcp4", []netip.Addr{first, next}, "443", opt)
	if err != nil || conn != client || calls != 1 {
		t.Fatalf("fallback: calls %d, error %v", calls, err)
	}
}

func TestDialContextDialerSelection(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr(host)
	original := &net.Dialer{Timeout: time.Second, KeepAlive: 17 * time.Second}
	keepAlive := original.KeepAlive
	config := original.KeepAliveConfig
	for _, tc := range []struct {
		name   string
		dialer NetDialer
	}{
		{"default", nil},
		{"net.Dialer copy", original},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := dialContext(ctx, "tcp4", address, port, option{netDialer: tc.dialer})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if conn.RemoteAddr().String() != listener.Addr().String() {
				t.Fatalf("wrong destination: %s", conn.RemoteAddr())
			}
		})
	}
	if original.KeepAlive != keepAlive || original.KeepAliveConfig != config {
		t.Fatal("caller-owned dialer was mutated")
	}
	t.Run("custom", func(t *testing.T) {
		wantErr := errors.New("custom dialer")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		custom := NetDialerFunc(func(gotCtx context.Context, network, addr string) (net.Conn, error) {
			if gotCtx != ctx || network != "tcp4" || addr != listener.Addr().String() {
				t.Errorf("custom dialer arguments changed: %s %s", network, addr)
			}
			return nil, wantErr
		})
		_, err := dialContext(ctx, "tcp4", address, port, option{netDialer: custom})
		if !errors.Is(err, wantErr) {
			t.Fatalf("custom dialer error = %v", err)
		}
	})
}

func TestTFODelayedWriteAfterDialContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := dialTFO(ctx, net.Dialer{}, "tcp", "127.0.0.1:1")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	tfo := conn.(*tfoConn)
	tfo.dialFn = func(ctx context.Context, earlyData []byte) (net.Conn, error) {
		if ctx.Err() != nil || string(earlyData) != "first write" {
			t.Fatalf("delayed dial lost its context or early data: %v %q", ctx.Err(), earlyData)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("delayed dial must retain its independent timeout")
		}
		return client, nil
	}
	if n, err := conn.Write([]byte("first write")); err != nil || n != len("first write") {
		t.Fatalf("delayed Write = %d, %v", n, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(tfo.ctx.Err(), context.Canceled) {
		t.Fatal("Close did not cancel the delayed dial context")
	}
}

func TestRouterTFOLateDial(t *testing.T) {
	conn, err := dialTFO(t.Context(), net.Dialer{}, "tcp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	c := conn.(*tfoConn)
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	started := make(chan struct{})
	c.dialFn = func(ctx context.Context, _ []byte) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return client, nil
	}
	done := make(chan error, 1)
	go func() { _, err := c.Write([]byte("test")); done <- err }()
	<-started
	_ = c.Close()
	if err := <-done; !errors.Is(err, io.ErrClosedPipe) || c.Upstream() != nil {
		t.Fatalf("late dial published: %v", err)
	}
	if err := client.SetDeadline(time.Now()); err == nil {
		t.Fatal("late socket not closed")
	}
}
