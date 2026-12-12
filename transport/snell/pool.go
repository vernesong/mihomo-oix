package snell

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/pool"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowaead"
)

type Pool struct {
	pool    *pool.Pool[*pooledEntry]
	factory func(context.Context) (*Snell, error)
	closed  atomic.Bool
	// idleAge is how long a connection may wait in the pool.
	idleAge time.Duration
}

func (p *Pool) Warm(ctx context.Context, count int) {
	for range count {
		if p.closed.Load() || ctx.Err() != nil {
			return
		}
		conn, err := p.factory(ctx)
		if err != nil {
			return
		}
		if ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		p.put(conn)
	}
}

const (
	poolConnNew int32 = iota
	poolConnReusable
	poolConnClosed

	defaultIdleAge = 15 * time.Second
)

const (
	entryWaiting int32 = iota
	entryClaimed
	entryExpired
)

// pooledEntry is a connection in the pool. The pool only ages entries out when
// something asks for one, so a timer closes a connection nobody takes: an
// HTTP/3 stream pins its QUIC session for as long as it is open.
type pooledEntry struct {
	conn   *Snell
	mu     sync.Mutex
	state  int32
	expiry *time.Timer
}

func (e *pooledEntry) park(maxAge time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if maxAge > 0 {
		e.expiry = time.AfterFunc(maxAge, e.expire)
	}
}

func (e *pooledEntry) expire() {
	e.mu.Lock()
	if e.state != entryWaiting {
		e.mu.Unlock()
		return
	}
	e.state = entryExpired
	e.expiry = nil
	e.mu.Unlock()
	_ = e.conn.Close()
}

// claim takes the entry out of the pool; false once it closed while waiting.
func (e *pooledEntry) claim() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == entryExpired {
		return false
	}
	e.state = entryClaimed
	if e.expiry != nil {
		e.expiry.Stop()
		e.expiry = nil
	}
	return true
}

func (e *pooledEntry) evict() {
	e.mu.Lock()
	e.state = entryExpired
	if e.expiry != nil {
		e.expiry.Stop()
		e.expiry = nil
	}
	e.mu.Unlock()
	_ = e.conn.Close()
}

func (p *Pool) Get() (net.Conn, error) {
	return p.GetContext(context.Background())
}

func (p *Pool) GetContext(ctx context.Context) (net.Conn, error) {
	for {
		// A canceled request closes the connection it takes before using it.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := p.pool.GetContext(ctx)
		if err != nil {
			return nil, err
		}
		if !entry.claim() {
			// The timer closed it while it waited.
			_ = entry.conn.Close()
			continue
		}
		if err := ctx.Err(); err != nil {
			_ = entry.conn.Close()
			return nil, err
		}

		return &PoolConn{Snell: entry.conn, pool: p}, nil
	}
}

func (p *Pool) Put(conn *Snell) {
	if err := HalfClose(conn); err != nil {
		_ = conn.Close()
		return
	}

	p.put(conn)
}

func (p *Pool) put(conn *Snell) {
	entry := &pooledEntry{conn: conn}
	entry.park(p.idleAge)
	p.pool.Put(entry)
}

func (p *Pool) Close() error {
	p.closed.Store(true)
	return p.pool.Close()
}

// PoolConn is one request on a pooled connection. Once Close hands the connection back to
// the pool it belongs to the next request, so every later call on this PoolConn fails
// instead of reaching that request's stream.
type PoolConn struct {
	*Snell
	pool               *Pool
	closeWriteOnce     sync.Once
	closeWriteReusable bool
	closeWriteErr      error
	closeOnce          sync.Once
	closeErr           error
	reusableState      atomic.Int32
	peerClosed         atomic.Bool

	ioMu     sync.Mutex
	inFlight int  // Read, Write and deadline calls in progress
	released bool // set by Close: the connection is no longer this request's
}

func (pc *PoolConn) enter() bool {
	pc.ioMu.Lock()
	defer pc.ioMu.Unlock()
	if pc.released {
		return false
	}
	pc.inFlight++
	return true
}

func (pc *PoolConn) leave() {
	pc.ioMu.Lock()
	pc.inFlight--
	pc.ioMu.Unlock()
}

// release ends this request's use of the connection and reports whether no Read, Write
// or deadline call is still running on it.
func (pc *PoolConn) release() (idle bool) {
	pc.ioMu.Lock()
	defer pc.ioMu.Unlock()
	pc.released = true
	return pc.inFlight == 0
}

func (pc *PoolConn) Read(b []byte) (int, error) {
	if !pc.enter() {
		return 0, net.ErrClosed
	}
	defer pc.leave()
	n, err := pc.Snell.Read(b)
	if err == shadowaead.ErrZeroChunk {
		pc.peerClosed.Store(true)
		return n, io.EOF
	}
	return n, err
}

func (pc *PoolConn) Write(b []byte) (int, error) {
	if !pc.enter() {
		return 0, net.ErrClosed
	}
	defer pc.leave()
	return pc.Snell.Write(b)
}

func (pc *PoolConn) SetDeadline(t time.Time) error {
	if !pc.enter() {
		return net.ErrClosed
	}
	defer pc.leave()
	return pc.Snell.SetDeadline(t)
}

func (pc *PoolConn) SetReadDeadline(t time.Time) error {
	if !pc.enter() {
		return net.ErrClosed
	}
	defer pc.leave()
	return pc.Snell.SetReadDeadline(t)
}

func (pc *PoolConn) SetWriteDeadline(t time.Time) error {
	if !pc.enter() {
		return net.ErrClosed
	}
	defer pc.leave()
	return pc.Snell.SetWriteDeadline(t)
}

// MarkReusable allows Close to return this request to the pool after the request header is committed.
func (pc *PoolConn) MarkReusable() {
	pc.reusableState.CompareAndSwap(poolConnNew, poolConnReusable)
}

func (pc *PoolConn) CloseWrite() error {
	_, err := pc.closeWrite()
	return err
}

func (pc *PoolConn) closeWrite() (bool, error) {
	pc.closeWriteOnce.Do(func() {
		if pc.reusableState.Swap(poolConnClosed) != poolConnReusable {
			pc.closeWriteErr = pc.Snell.Close()
			return
		}
		pc.closeWriteReusable = true
		pc.closeWriteErr = writeZeroChunk(pc.Snell)
	})
	return pc.closeWriteReusable, pc.closeWriteErr
}

func (pc *PoolConn) Close() error {
	pc.closeOnce.Do(func() {
		if !pc.release() {
			// A Read, Write or deadline call still runs: the end of request marker cannot
			// be ordered after its bytes, and a late deadline or I/O call would affect
			// the next request. Closing also unblocks it.
			pc.closeErr = pc.Snell.Close()
			return
		}

		reusable, err := pc.closeWrite()
		if err != nil {
			pc.closeErr = err
			_ = pc.Snell.Close()
			return
		}
		if !reusable {
			return
		}

		if !pc.peerClosed.Load() {
			_ = pc.Snell.Close()
			return
		}
		// Both deadlines belong to the request that just finished.
		_ = pc.Snell.SetDeadline(time.Time{})
		pc.reply = false
		pc.pool.put(pc.Snell)
	})
	return pc.closeErr
}

func NewPool(factory func(context.Context) (*Snell, error)) *Pool {
	p := pool.New[*pooledEntry](
		func(ctx context.Context) (*pooledEntry, error) {
			conn, err := factory(ctx)
			if err != nil {
				return nil, err
			}
			return &pooledEntry{conn: conn}, nil
		},
		pool.WithAge[*pooledEntry](defaultIdleAge.Milliseconds()),
		pool.WithSize[*pooledEntry](10),
		pool.WithEvict[*pooledEntry](func(item *pooledEntry) {
			item.evict()
		}),
	)

	return &Pool{pool: p, factory: factory, idleAge: defaultIdleAge}
}
