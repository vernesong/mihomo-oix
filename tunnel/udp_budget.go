package tunnel

import (
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/router"
	C "github.com/metacubex/mihomo/constant"

	list "github.com/bahlo/generic-list-go"
)

// Count the backing buffers, including packets waiting on resolution and sniffing.
var queuedUDP = router.NewBudget(8<<20, 2<<20)

type chargedPacket struct {
	C.UDPPacket
	size int
}

func (p *chargedPacket) Drop() {
	p.UDPPacket.Drop()
	queuedUDP.Give(p.size)
}

type udpRoute struct {
	key            string
	origin, target netip.Addr
	used           time.Time
}

// Both indices share the same lifetime. An active source can talk to many
// different destinations without ever reaching the session idle timeout.
type udpRoutes struct {
	forward  map[string]*list.Element[udpRoute]
	reverse  map[netip.Addr]*list.Element[udpRoute]
	recent   list.List[udpRoute]
	capacity int
}

func newUDPRoutes(capacity int) *udpRoutes {
	return &udpRoutes{forward: make(map[string]*list.Element[udpRoute]), reverse: make(map[netip.Addr]*list.Element[udpRoute]), capacity: capacity}
}

func (r *udpRoutes) prune(reserve int) {
	for e := r.recent.Front(); e != nil; e = r.recent.Front() {
		if len(r.forward)+reserve <= r.capacity && time.Since(e.Value.used) < udpTimeout {
			break
		}
		delete(r.forward, e.Value.key)
		r.recent.Remove(e)
		target := e.Value.target
		if r.reverse[target] == e {
			delete(r.reverse, target)
			// Several fake addresses can refer to the same endpoint.
			for next := r.recent.Front(); next != nil; next = next.Next() {
				if next.Value.target == target && next.Value.origin.IsValid() {
					r.reverse[target] = next
					break
				}
			}
		}
	}
}

func (r *udpRoutes) touch(e *list.Element[udpRoute]) {
	e.Value.used = time.Now()
	r.recent.MoveToBack(e)
}

func (r *udpRoutes) add(key string, origin, target netip.Addr) {
	if !target.IsValid() {
		return
	}
	r.prune(0)
	if e := r.forward[key]; e != nil {
		r.touch(e)
		return
	}
	r.prune(1)
	e := r.recent.PushBack(udpRoute{key: key, origin: origin, target: target, used: time.Now()})
	r.forward[key] = e
	if origin.IsValid() && r.reverse[target] == nil {
		r.reverse[target] = e
	}
}

func (r *udpRoutes) lookup(key string) netip.Addr {
	r.prune(0)
	if e := r.forward[key]; e != nil {
		r.touch(e)
		return e.Value.target
	}
	return netip.Addr{}
}

func (r *udpRoutes) restore(target netip.Addr) netip.Addr {
	r.prune(0)
	if e := r.reverse[target]; e != nil {
		r.touch(e)
		return e.Value.origin
	}
	return target
}
