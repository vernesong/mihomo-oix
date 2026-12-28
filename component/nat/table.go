package nat

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/router"
	"github.com/metacubex/mihomo/common/xsync"
	C "github.com/metacubex/mihomo/constant"

	list "github.com/bahlo/generic-list-go"
)

var (
	ErrReaderLimit = errors.New("udp reply socket limit reached")
	sessions       = router.NewBudget(4096, 1024)
	readers        = router.NewBudget(1024, 384)
)

type Table struct {
	mapping xsync.Map[string, *entry]
}

const (
	// Each transparent reply socket also owns a reader and a packet buffer.
	maxLocalEndpoints = 128
	localIdle         = 60 * time.Second
)

type endpoint struct {
	key  string
	conn *net.UDPConn
	used time.Time
}

type entry struct {
	PacketSender C.PacketSender
	mu           sync.Mutex
	closed       bool
	local        map[string]*list.Element[endpoint]
	recent       list.List[endpoint]
	timer        *time.Timer
}

func (t *Table) GetOrCreate(key string, maker func() C.PacketSender) (C.PacketSender, bool) {
	item, loaded := t.mapping.LoadOrCompute(key, func() (*entry, bool) {
		if !sessions.Take(1) {
			return nil, true
		}
		return &entry{PacketSender: maker()}, false
	})
	if item == nil {
		return nil, false
	}
	return item.PacketSender, loaded
}

func (t *Table) Delete(key string) {
	e, ok := t.mapping.LoadAndDelete(key)
	if !ok {
		return
	}
	e.mu.Lock()
	e.closed = true
	sessions.Give(1)
	if e.timer != nil {
		e.timer.Stop()
	}
	local := e.local
	e.local = nil
	e.mu.Unlock()
	for _, el := range local {
		_ = el.Value.conn.Close()
		readers.Give(1)
	}
}

func (e *entry) touch(el *list.Element[endpoint]) {
	el.Value.used = time.Now()
	e.recent.MoveToBack(el)
}

func (e *entry) remove(el *list.Element[endpoint]) {
	delete(e.local, el.Value.key)
	e.recent.Remove(el)
	_ = el.Value.conn.Close()
}

func (e *entry) release(el *list.Element[endpoint]) {
	e.remove(el)
	readers.Give(1)
}

// One timer per source, not per destination. Touching a busy endpoint only
// changes its position; the timer rechecks the oldest timestamp when it fires.
func (e *entry) expire() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	for e.recent.Len() != 0 {
		oldest := e.recent.Front()
		if remaining := localIdle - time.Since(oldest.Value.used); remaining > 0 {
			e.timer.Reset(remaining)
			return
		}
		e.release(oldest)
	}
	e.timer = nil
}

// GetOrCreateLocalConn serializes local bind/connect only for this source.
// Only the creator should start the reader. No network I/O runs under the lock.
func (t *Table) GetOrCreateLocalConn(local, remote string, dial func() (*net.UDPConn, error)) (*net.UDPConn, bool, error) {
	e, ok := t.mapping.Load(local)
	if !ok {
		return nil, false, net.ErrClosed
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, false, net.ErrClosed
	}
	if el := e.local[remote]; el != nil {
		e.touch(el)
		return el.Value.conn, true, nil
	}
	replace := len(e.local) >= maxLocalEndpoints
	if !replace && !readers.Take(1) {
		return nil, false, ErrReaderLimit
	}
	conn, err := dial()
	if err != nil {
		if !replace {
			readers.Give(1)
		}
		return nil, false, err
	}
	if e.local == nil {
		e.local = make(map[string]*list.Element[endpoint])
	}
	if replace { // Transfer the slot only after a successful dial.
		e.remove(e.recent.Front())
	}
	e.local[remote] = e.recent.PushBack(endpoint{key: remote, conn: conn, used: time.Now()})
	if e.timer == nil {
		e.timer = time.AfterFunc(localIdle, e.expire)
	}
	return conn, false, nil
}

func (t *Table) TouchLocalConn(local, remote string, conn *net.UDPConn) {
	if e, ok := t.mapping.Load(local); ok {
		e.mu.Lock()
		defer e.mu.Unlock()
		if el := e.local[remote]; el != nil && el.Value.conn == conn {
			e.touch(el)
		}
	}
}

// An old reader can outlive eviction, or even a whole NAT session.
func (t *Table) DeleteLocalConn(local, remote string, conn *net.UDPConn) {
	if e, ok := t.mapping.Load(local); ok {
		e.mu.Lock()
		defer e.mu.Unlock()
		if el := e.local[remote]; el != nil && el.Value.conn == conn {
			e.release(el)
		}
	}
}

func New() *Table {
	return &Table{}
}
