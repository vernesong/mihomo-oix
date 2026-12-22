package tunnel

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestRouteLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newUDPRoutes(2)
		a := netip.MustParseAddr("198.18.0.1")
		b := a.Next()
		dest := netip.MustParseAddr("192.0.2.1")
		r.add("a", a, netip.Addr{})
		r.add("a", a, dest)
		r.add("b", b, dest)
		if r.restore(dest) != a || r.lookup("b") != dest {
			t.Fatal("lost first reverse mapping")
		}
		r.add("c", b.Next(), dest.Next())
		if r.restore(dest) != b || r.lookup("a").IsValid() {
			t.Fatal("eviction did not repair reverse lookup")
		}
		time.Sleep(40 * time.Second)
		if r.restore(dest) != b {
			t.Fatal("premature expiry")
		}
		time.Sleep(30 * time.Second)
		if r.lookup("b") != dest || r.lookup("c").IsValid() {
			t.Fatal("reply did not keep mapping alive")
		}
		time.Sleep(61 * time.Second)
		if r.restore(dest) != dest || len(r.forward) != 0 || len(r.reverse) != 0 {
			t.Fatal("idle mapping retained")
		}
	})
}

type droppedPacket struct {
	C.PacketAdapter
	dropped *atomic.Int32
}

func (p droppedPacket) Drop() { p.dropped.Add(1) }

func TestConcurrentCloseDrainsPackets(t *testing.T) {
	for range 100 {
		sender := newPacketSender()
		var dropped atomic.Int32
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 256 {
					sender.Send(droppedPacket{dropped: &dropped})
				}
			})
		}
		sender.Close()
		wg.Wait()
		if dropped.Load() != 1024 {
			t.Fatalf("dropped %d/1024", dropped.Load())
		}
	}
}

func TestRouterQueuedBytes(t *testing.T) {
	if queuedUDP == nil {
		t.Skip("router process only")
	}
	var dropped atomic.Int32
	const size = 16384
	sender := newPacketSender()
	for range 5000 {
		if !queuedUDP.Take(size) {
			t.Fatal("queue capacity leaked")
		}
		sender.Send(C.NewPacketAdapter(&chargedPacket{fakeDatagram{droppedPacket: droppedPacket{dropped: &dropped}}, size}, &C.Metadata{}))
	}
	sender.Close()
	if dropped.Load() != 5000 || !queuedUDP.Take(2<<20) {
		t.Fatal("lost packet accounting")
	}
	queuedUDP.Give(2 << 20)
}

type fakeDatagram struct{ droppedPacket }

func (fakeDatagram) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000} }
