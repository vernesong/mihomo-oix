package nat

import (
	"errors"
	"net"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func localSocket() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func session(t *testing.T) *Table {
	t.Helper()
	table := New()
	table.GetOrCreate("client", func() C.PacketSender { return nil })
	return table
}

func assertClosed(t *testing.T, c *net.UDPConn) {
	t.Helper()
	if err := c.SetReadDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("socket not closed: %v", err)
	}
}

func TestLocalEndpointExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := session(t)
		defer table.Delete("client")
		get := func(key string) *net.UDPConn {
			c, _, err := table.GetOrCreateLocalConn("client", key, localSocket)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		idle, read, write := get("idle"), get("read"), get("write")
		time.Sleep(40 * time.Second)
		table.TouchLocalConn("client", "read", read)
		if get("write") != write {
			t.Fatal("did not reuse socket")
		}
		time.Sleep(21 * time.Second)
		assertClosed(t, idle)
		if get("read") != read || get("write") != write {
			t.Fatal("active endpoint evicted")
		}
		fresh := get("idle")
		table.DeleteLocalConn("client", "idle", idle)
		if fresh == idle || get("idle") != fresh {
			t.Fatal("stale reader removed replacement")
		}
		time.Sleep(61 * time.Second)
		for _, c := range []*net.UDPConn{read, write, fresh} {
			assertClosed(t, c)
		}
	})
}

func TestLocalEndpointLimit(t *testing.T) {
	table := session(t)
	defer table.Delete("client")
	var sockets []*net.UDPConn
	for i := 0; i < maxLocalEndpoints; i++ {
		c, _, err := table.GetOrCreateLocalConn("client", string(rune(i)), localSocket)
		if err != nil {
			t.Fatal(err)
		}
		sockets = append(sockets, c)
	}
	table.TouchLocalConn("client", string(rune(0)), sockets[0])
	if _, _, err := table.GetOrCreateLocalConn("client", "extra", localSocket); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, sockets[1])
	if c, _, _ := table.GetOrCreateLocalConn("client", string(rune(0)), localSocket); c != sockets[0] {
		t.Fatal("most recent endpoint evicted")
	}
}

func TestLocalEndpointLifecycle(t *testing.T) {
	table := session(t)
	fail := errors.New("no sockets")
	if _, _, err := table.GetOrCreateLocalConn("client", "same", func() (*net.UDPConn, error) { return nil, fail }); !errors.Is(err, fail) {
		t.Fatal("failed dial was cached or ignored")
	}
	var dials atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, _, err := table.GetOrCreateLocalConn("client", "same", func() (*net.UDPConn, error) {
				dials.Add(1)
				return localSocket()
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if dials.Load() != 1 {
		t.Fatalf("got %d dials", dials.Load())
	}
	old, _, _ := table.GetOrCreateLocalConn("client", "same", localSocket)
	table.Delete("client")
	assertClosed(t, old)
	if _, _, err := table.GetOrCreateLocalConn("client", "same", localSocket); !errors.Is(err, net.ErrClosed) {
		t.Fatal("resurrected deleted session")
	}
	table.GetOrCreate("client", func() C.PacketSender { return nil })
	defer table.Delete("client")
	fresh, _, err := table.GetOrCreateLocalConn("client", "same", localSocket)
	if err != nil {
		t.Fatal(err)
	}
	table.DeleteLocalConn("client", "same", old)
	if c, _, _ := table.GetOrCreateLocalConn("client", "same", localSocket); c != fresh {
		t.Fatal("old session removed new socket")
	}
}

func TestDeleteWhileBinding(t *testing.T) {
	table := session(t)
	started, resume := make(chan struct{}), make(chan struct{})
	var old *net.UDPConn
	var wg sync.WaitGroup
	wg.Go(func() {
		c, _, err := table.GetOrCreateLocalConn("client", "same", func() (*net.UDPConn, error) {
			close(started)
			<-resume
			return localSocket()
		})
		if err != nil {
			t.Error(err)
		}
		old = c
	})
	<-started
	wg.Go(func() { table.Delete("client") })
	close(resume)
	wg.Wait()
	if old == nil {
		t.Fatal("no socket created")
	}
	assertClosed(t, old)
}

func TestRouterSessionRecovery(t *testing.T) {
	if sessions == nil {
		t.Skip("router process only")
	}
	table := New()
	var created int
	create := func() C.PacketSender { created++; return nil }
	for i := 0; i < 8192; i++ {
		table.GetOrCreate(strconv.Itoa(i), create)
		if created == i {
			break
		}
	}
	want := 4096
	if debug.SetMemoryLimit(-1) <= 64<<20 {
		want = 1024
	}
	if created != want {
		t.Fatalf("unexpected limit %d", created)
	}
	if _, loaded := table.GetOrCreate("0", create); !loaded {
		t.Fatal("lost existing sender")
	}
	table.Delete("0")
	count := created
	table.GetOrCreate("0", create)
	if created != count+1 {
		t.Fatal("session limit did not recover")
	}
	for i := range count {
		table.Delete(strconv.Itoa(i))
	}
}

func TestRouterReaders(t *testing.T) {
	if readers == nil {
		t.Skip("router process only")
	}
	table := session(t)
	defer table.Delete("client")
	table.GetOrCreate("other", func() C.PacketSender { return nil })
	defer table.Delete("other")
	for i := range maxLocalEndpoints {
		if _, _, err := table.GetOrCreateLocalConn("client", strconv.Itoa(i), localSocket); err != nil {
			t.Fatal(err)
		}
	}
	held := 0
	for readers.Take(1) {
		held++
	}
	defer readers.Give(held)
	if _, _, err := table.GetOrCreateLocalConn("other", "new", localSocket); !errors.Is(err, ErrReaderLimit) {
		t.Fatal(err)
	}
	if _, _, err := table.GetOrCreateLocalConn("client", "new", localSocket); err != nil {
		t.Fatal(err)
	}
	if _, loaded, err := table.GetOrCreateLocalConn("client", "1", localSocket); !loaded || err != nil {
		t.Fatal("existing endpoint lost")
	}
	if readers.Take(1) {
		t.Fatal("slot given up on replacement")
	}
}
