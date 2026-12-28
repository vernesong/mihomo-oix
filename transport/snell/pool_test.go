package snell

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mpool "github.com/metacubex/mihomo/component/pool"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowaead"
)

func TestPoolConnCloseIsIdempotent(t *testing.T) {
	rawConn := &recordingConn{
		readData: []byte{CommandTunnel},
		readErr:  shadowaead.ErrZeroChunk,
	}
	pooledConn := &Snell{Conn: rawConn}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return nil, errors.New("factory should not be called")
	})
	conn := &PoolConn{Snell: pooledConn, pool: pool}

	if _, err := conn.Write([]byte{Version, CommandConnectV2, 0}); err != nil {
		t.Fatal(err)
	}
	conn.MarkReusable()
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected peer half-close before pooling, got %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	if rawConn.writes != 2 {
		t.Fatalf("close should send the request and one half-close record, got %d writes", rawConn.writes)
	}
	if rawConn.reads != 2 {
		t.Fatalf("close should observe the peer half-close before pooling, got %d reads", rawConn.reads)
	}

	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != pooledConn {
		t.Fatal("pooled connection mismatch")
	}
}

func TestWarmupAuthenticatesConnection(t *testing.T) {
	rawConn := &recordingConn{readData: []byte{CommandPong}}
	conn := &Snell{Conn: rawConn}
	if err := conn.Warmup(); err != nil {
		t.Fatal(err)
	}
	if rawConn.writes != 1 || rawConn.reads != 1 {
		t.Fatalf("warmup I/O = writes:%d reads:%d", rawConn.writes, rawConn.reads)
	}
}

type warmupWriteSignalConn struct {
	net.Conn
	started chan struct{}
}

func (c *warmupWriteSignalConn) Write(b []byte) (int, error) {
	close(c.started)
	return c.Conn.Write(b)
}

func TestWarmupContextCancellationInterruptsIO(t *testing.T) {
	for _, readRequest := range []bool{false, true} {
		name := "blocked write"
		if readRequest {
			name = "blocked reply"
		}
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn := &warmupWriteSignalConn{Conn: client, started: make(chan struct{})}
			result := make(chan error, 1)
			go func() { result <- (&Snell{Conn: conn}).WarmupContext(ctx) }()
			select {
			case <-conn.started:
			case <-time.After(time.Second):
				t.Fatal("warmup did not begin writing the authentication request")
			}
			if readRequest {
				if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				var request [3]byte
				if _, err := io.ReadFull(server, request[:]); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("warmup error = %v, want context.Canceled", err)
				}
			case <-time.After(time.Second):
				t.Fatal("warmup remained blocked after cancellation")
			}
		})
	}
}

func TestWarmupContextSuccessDetachesCancellation(t *testing.T) {
	rawConn := &recordingConn{readData: []byte{CommandPong}}
	conn := &Snell{Conn: rawConn}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := conn.WarmupContext(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	if rawConn.closed {
		t.Fatal("completed warmup retained the request cancellation callback")
	}
	if _, err := conn.Write([]byte("next request")); err != nil {
		t.Fatalf("connection cannot be reused after warmup: %v", err)
	}
}

func TestPoolConnCloseBeforeRequestClosesRawConnection(t *testing.T) {
	rawConn := &recordingConn{}
	pooledConn := &Snell{Conn: rawConn}
	factoryConn := &Snell{Conn: &recordingConn{}}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return factoryConn, nil
	})
	conn := &PoolConn{Snell: pooledConn, pool: pool}

	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	if rawConn.writes != 0 {
		t.Fatalf("close before request should not send half-close record, got %d writes", rawConn.writes)
	}
	if !rawConn.closed {
		t.Fatal("close before request should close the raw connection")
	}

	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != factoryConn {
		t.Fatal("unstarted connection should not be returned to the pool")
	}
}

func TestPoolConnCloseAfterRequestBeforeReusableClosesRawConnection(t *testing.T) {
	rawConn := &recordingConn{}
	pooledConn := &Snell{Conn: rawConn}
	factoryConn := &Snell{Conn: &recordingConn{}}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return factoryConn, nil
	})
	conn := &PoolConn{Snell: pooledConn, pool: pool}

	if _, err := conn.Write([]byte{Version, CommandConnectV2, 0}); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	if rawConn.writes != 1 {
		t.Fatalf("close before reusable should only send the request, got %d writes", rawConn.writes)
	}
	if !rawConn.closed {
		t.Fatal("close before reusable should close the raw connection")
	}

	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != factoryConn {
		t.Fatal("connection closed before reusable should not be returned to the pool")
	}
}

func TestPoolConnCloseWriteBeforeRequestClosesRawConnection(t *testing.T) {
	rawConn := &recordingConn{}
	pooledConn := &Snell{Conn: rawConn}
	factoryConn := &Snell{Conn: &recordingConn{}}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return factoryConn, nil
	})
	conn := &PoolConn{Snell: pooledConn, pool: pool}

	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if rawConn.writes != 0 {
		t.Fatalf("CloseWrite before request should not send half-close record, got %d writes", rawConn.writes)
	}
	if !rawConn.closed {
		t.Fatal("CloseWrite before request should close the raw connection")
	}

	// MarkReusable must not revive a connection that already took the raw-close path.
	conn.MarkReusable()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != factoryConn {
		t.Fatal("unstarted connection should not be returned to the pool")
	}
}

func TestPoolConnCloseWriteDoesNotReturnConnectionToPool(t *testing.T) {
	rawConn := &recordingConn{
		readErr: shadowaead.ErrZeroChunk,
	}
	pooledConn := &Snell{Conn: rawConn, reply: true}
	factoryConn := &Snell{Conn: &recordingConn{}}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return factoryConn, nil
	})
	conn := &PoolConn{Snell: pooledConn, pool: pool}

	if _, err := conn.Write([]byte{Version, CommandConnectV2, 0}); err != nil {
		t.Fatal(err)
	}
	conn.MarkReusable()
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != factoryConn {
		t.Fatal("CloseWrite should not put the active connection back into the pool")
	}
	if rawConn.writes != 2 {
		t.Fatalf("CloseWrite should send the request and one half-close record, got %d writes", rawConn.writes)
	}
	if !pooledConn.reply {
		t.Fatal("CloseWrite should not reset reply while the read side may still be active")
	}
	if _, err = conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected peer half-close before pooling, got %v", err)
	}

	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	got, err = takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != pooledConn {
		t.Fatal("Close should return the connection to the pool after CloseWrite")
	}
	if rawConn.writes != 2 {
		t.Fatalf("Close after CloseWrite should not send another half-close record, got %d writes", rawConn.writes)
	}
	if rawConn.reads != 1 {
		t.Fatalf("Close should observe the peer half-close before pooling, got %d reads", rawConn.reads)
	}
	if pooledConn.reply {
		t.Fatal("Close should reset reply before returning the connection to the pool")
	}
}

func TestPoolConnCloseWithoutPeerHalfCloseClosesRawConnection(t *testing.T) {
	rawConn := &recordingConn{}
	pooledConn := &Snell{Conn: rawConn}
	factoryConn := &Snell{Conn: &recordingConn{}}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return factoryConn, nil
	})
	conn := &PoolConn{Snell: pooledConn, pool: pool}

	if _, err := conn.Write([]byte{Version, CommandConnectV2, 0}); err != nil {
		t.Fatal(err)
	}
	conn.MarkReusable()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	if !rawConn.closed {
		t.Fatal("connection without peer half-close should close the raw connection")
	}
	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != factoryConn {
		t.Fatal("connection without peer half-close should not be returned to the pool")
	}
}

func TestPoolConnReadZeroChunkReturnsEOF(t *testing.T) {
	conn := &PoolConn{Snell: &Snell{Conn: zeroChunkConn{}, reply: true}}

	n, err := conn.Read(make([]byte, 1))
	if n != 0 {
		t.Fatalf("read length mismatch: %d", n)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF for zero chunk, got %v", err)
	}
}

type recordingConn struct {
	writes   int
	reads    int
	readData []byte
	readErr  error
	closed   bool
}

func (c *recordingConn) Read(b []byte) (int, error) {
	c.reads++
	if len(c.readData) > 0 {
		n := copy(b, c.readData)
		c.readData = c.readData[n:]
		return n, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.writes++
	return len(b), nil
}

func (c *recordingConn) Close() error {
	c.closed = true
	return nil
}

func (*recordingConn) LocalAddr() net.Addr {
	return recordingAddr("local")
}

func (*recordingConn) RemoteAddr() net.Addr {
	return recordingAddr("remote")
}

func (*recordingConn) SetDeadline(time.Time) error {
	return nil
}

func (*recordingConn) SetReadDeadline(time.Time) error {
	return nil
}

func (*recordingConn) SetWriteDeadline(time.Time) error {
	return nil
}

type recordingAddr string

func (a recordingAddr) Network() string {
	return string(a)
}

func (a recordingAddr) String() string {
	return string(a)
}

type zeroChunkConn struct{}

func (zeroChunkConn) Read([]byte) (int, error) {
	return 0, shadowaead.ErrZeroChunk
}

func (zeroChunkConn) Write(b []byte) (int, error) {
	return len(b), nil
}

func (zeroChunkConn) Close() error {
	return nil
}

func (zeroChunkConn) LocalAddr() net.Addr {
	return recordingAddr("local")
}

func (zeroChunkConn) RemoteAddr() net.Addr {
	return recordingAddr("remote")
}

func (zeroChunkConn) SetDeadline(time.Time) error {
	return nil
}

func (zeroChunkConn) SetReadDeadline(time.Time) error {
	return nil
}

func (zeroChunkConn) SetWriteDeadline(time.Time) error {
	return nil
}

func TestPoolGetContextKeepsIdleConnectionForCanceledContext(t *testing.T) {
	pool := NewPool(func(context.Context) (*Snell, error) {
		return nil, errors.New("unexpected dial")
	})
	idle := &Snell{Conn: &recordingConn{}}
	pool.put(idle)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pool.GetContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetContext() error = %v, want context.Canceled", err)
	}
	got, err := takeIdle(pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != idle {
		t.Fatal("a canceled request took the idle connection")
	}
}

func TestPoolWarmDuringStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		gate := make(chan struct{})
		p := NewPool(func(context.Context) (*Snell, error) {
			dials.Add(1)
			<-gate
			return &Snell{Conn: &recordingConn{}}, nil
		})
		defer p.Close()
		ctx := context.Background()
		p.StartWarm(ctx, 2, time.Second)
		synctest.Wait()
		for range 10 {
			go p.WarmAfterIdle(ctx, 2, time.Second)
		}
		synctest.Wait()
		if n := dials.Load(); n != 1 {
			t.Errorf("started %d dials while first preconnect was pending", n)
		}
		close(gate)
		synctest.Wait()
		if n := dials.Load(); n != 2 {
			t.Fatalf("got %d dials, expected only the startup batch", n)
		}
	})
}

func TestPoolWarmPartialStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		gate := make(chan struct{})
		p := NewPool(func(context.Context) (*Snell, error) {
			if dials.Add(1) == 2 {
				<-gate
			}
			return &Snell{Conn: &recordingConn{}}, nil
		})
		defer p.Close()
		ctx := context.Background()
		p.StartWarm(ctx, 2, time.Second)
		synctest.Wait()
		for range 10 {
			go p.WarmAfterIdle(ctx, 2, time.Second)
		}
		synctest.Wait()
		if dials.Load() != 3 || p.pool.Idle() != 2 {
			t.Errorf("dials=%d idle=%d while second dial is pending", dials.Load(), p.pool.Idle())
		}
		close(gate)
		synctest.Wait()
		if dials.Load() != 3 || p.pool.Idle() != 3 {
			t.Fatalf("dials=%d idle=%d, expected at most one extra connection", dials.Load(), p.pool.Idle())
		}
	})
}

func TestPoolWarmOneRefillPerBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		p := NewPool(func(context.Context) (*Snell, error) {
			dials.Add(1)
			return &Snell{Conn: &recordingConn{}}, nil
		})
		defer p.Close()
		ctx := context.Background()
		p.StartWarm(ctx, 2, time.Second)
		synctest.Wait()
		conn, err := p.GetForUse(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for range 10 {
			go p.WarmAfterIdle(ctx, 2, time.Second)
		}
		synctest.Wait()
		if dials.Load() != 3 || p.pool.Idle() != 2 {
			t.Fatalf("dials=%d idle=%d, expected a single refill", dials.Load(), p.pool.Idle())
		}
	})
}

func TestPoolWarmStopsOnceClosed(t *testing.T) {
	var pool *Pool
	dials := 0
	pool = NewPool(func(context.Context) (*Snell, error) {
		dials++
		if dials == 1 {
			_ = pool.Close()
		}
		conn, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		return &Snell{Conn: conn}, nil
	})
	pool.Warm(context.Background(), 3)
	if dials != 1 {
		t.Fatalf("warm-up dialed %d connections, want 1 before the pool closed", dials)
	}
}

// takeIdle returns the connection the pool would hand out next.
func takeIdle(p *Pool) (*Snell, error) {
	entry, err := p.pool.Get()
	if err != nil {
		return nil, err
	}
	return entry.conn, nil
}

// closeSignalConn reports when it is closed.
type closeSignalConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func newCloseSignalConn() *closeSignalConn {
	return &closeSignalConn{Conn: zeroChunkConn{}, closed: make(chan struct{})}
}

func (c *closeSignalConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func waitClosed(t *testing.T, c *closeSignalConn) {
	t.Helper()
	select {
	case <-c.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("connection was not closed")
	}
}

// The pool only ages entries out when something asks for one, so a connection
// nobody asks for would hold its transport (an HTTP/3 stream pins its QUIC
// session) for as long as the pool lives.
func TestPooledConnectionIsClosedAfterItsIdleAgeWithoutAGet(t *testing.T) {
	fresh := &Snell{Conn: newCloseSignalConn()}
	pool := NewPool(func(context.Context) (*Snell, error) {
		return fresh, nil
	})
	pool.idleAge = 50 * time.Millisecond
	idle := newCloseSignalConn()
	pool.put(&Snell{Conn: idle})

	waitClosed(t, idle)
	conn, err := pool.Get()
	if err != nil {
		t.Fatal(err)
	}
	if conn.(*PoolConn).Snell != fresh {
		t.Fatal("an aged-out connection was handed out")
	}
}

func TestClaimedPooledConnectionOutlivesItsIdleAge(t *testing.T) {
	pool := NewPool(func(context.Context) (*Snell, error) {
		return nil, errors.New("unexpected dial")
	})
	pool.idleAge = 100 * time.Millisecond
	busy := newCloseSignalConn()
	idle := &Snell{Conn: busy}
	pool.put(idle)
	conn, err := pool.Get()
	if err != nil {
		t.Fatal(err)
	}
	if conn.(*PoolConn).Snell != idle {
		t.Fatal("the idle connection was not reused")
	}
	time.Sleep(300 * time.Millisecond)
	select {
	case <-busy.closed:
		t.Fatal("a connection in use was closed by its idle age")
	default:
	}
}

func TestRepooledConnectionStartsANewIdleAge(t *testing.T) {
	pool := NewPool(func(context.Context) (*Snell, error) {
		return nil, errors.New("unexpected dial")
	})
	pool.idleAge = 400 * time.Millisecond
	conn := newCloseSignalConn()
	pool.put(&Snell{Conn: conn})
	time.Sleep(250 * time.Millisecond)
	taken, err := pool.Get()
	if err != nil {
		t.Fatal(err)
	}
	pool.put(taken.(*PoolConn).Snell)
	time.Sleep(250 * time.Millisecond)
	select {
	case <-conn.closed:
		t.Fatal("the first wait's timer closed a connection parked again")
	default:
	}
	waitClosed(t, conn)
}

func TestPoolCloseClosesIdleConnectionsAndRejectsReuse(t *testing.T) {
	pool := NewPool(func(context.Context) (*Snell, error) {
		return nil, errors.New("unexpected dial")
	})
	idle := newCloseSignalConn()
	pool.put(&Snell{Conn: idle})
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, idle)
	if _, err := pool.Get(); !errors.Is(err, mpool.ErrClosed) {
		t.Fatalf("Get() error = %v, want pool.ErrClosed", err)
	}
	late := newCloseSignalConn()
	pool.put(&Snell{Conn: late})
	waitClosed(t, late)
}

// Once Close returns a request's connection to the pool it carries the next request. A
// relay still running for the closed request (the connection was closed from outside,
// e.g. through the connections API) must not reach that stream: its upload would be sent
// to the next request's destination and it could read the next request's response.
func TestPoolConnUnusableAfterReturningToPool(t *testing.T) {
	psk := []byte("psk")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type serverView struct {
		second []byte
		err    error
	}
	serverDone := make(chan serverView, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverDone <- serverView{err: err}
			return
		}
		defer raw.Close()
		server := ServerStreamConn(raw, psk, Version4)
		buf := make([]byte, maxLength)
		readUntilZeroChunk := func(onData func([]byte)) error {
			for {
				n, err := server.Read(buf)
				if errors.Is(err, shadowaead.ErrZeroChunk) {
					return nil
				}
				if err != nil {
					return err
				}
				onData(buf[:n])
			}
		}

		// first request: answer, end the response, wait for the client's end of request
		if _, err := server.Read(buf); err != nil {
			serverDone <- serverView{err: err}
			return
		}
		_, _ = server.Write(append([]byte{CommandTunnel}, "first response"...))
		_, _ = server.Write(nil)
		if err := readUntilZeroChunk(func([]byte) {}); err != nil {
			serverDone <- serverView{err: err}
			return
		}

		// second request: answer its header, record everything it sends
		var second bytes.Buffer
		replied := false
		err = readUntilZeroChunk(func(b []byte) {
			second.Write(b)
			if !replied {
				replied = true
				_, _ = server.Write(append([]byte{CommandTunnel}, "second response"...))
			}
		})
		serverDone <- serverView{second: second.Bytes(), err: err}
	}()

	dials := 0
	pool := NewPool(func(ctx context.Context) (*Snell, error) {
		dials++
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		return StreamConn(raw, psk, Version4), nil
	})
	defer pool.Close()

	conn, err := pool.Get()
	if err != nil {
		t.Fatal(err)
	}
	first := conn.(*PoolConn)
	if err := WriteHeaderWithReuse(first, "first.example", 80, Version4, true); err != nil {
		t.Fatal(err)
	}
	first.MarkReusable()
	if got, err := io.ReadAll(first); err != nil || string(got) != "first response" {
		t.Fatalf("first response %q, %v", got, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	conn, err = pool.Get()
	if err != nil {
		t.Fatal(err)
	}
	second := conn.(*PoolConn)
	if second.Snell != first.Snell || dials != 1 {
		t.Fatalf("the second request did not reuse the connection (dials=%d)", dials)
	}
	if err := WriteHeaderWithReuse(second, "second.example", 443, Version4, true); err != nil {
		t.Fatal(err)
	}
	second.MarkReusable()

	if _, err := first.Write([]byte("first upload")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write on the closed request = %v, want net.ErrClosed", err)
	}
	if _, err := first.Read(make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read on the closed request = %v, want net.ErrClosed", err)
	}
	for name, set := range map[string]func(time.Time) error{
		"SetDeadline": first.SetDeadline, "SetReadDeadline": first.SetReadDeadline, "SetWriteDeadline": first.SetWriteDeadline,
	} {
		if err := set(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("%s on the closed request = %v, want net.ErrClosed", name, err)
		}
	}

	if got, err := io.ReadAll(io.LimitReader(second, int64(len("second response")))); err != nil || string(got) != "second response" {
		t.Fatalf("second response %q, %v", got, err)
	}
	if _, err := second.Write([]byte("second upload")); err != nil {
		t.Fatal(err)
	}
	if err := second.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	select {
	case view := <-serverDone:
		if view.err != nil {
			t.Fatalf("server: %v", view.err)
		}
		if bytes.Contains(view.second, []byte("first upload")) || !bytes.HasSuffix(view.second, []byte("second upload")) {
			t.Fatalf("the second request's stream carried %q", view.second)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish")
	}
}

// Close must not wait behind a Write stalled on an unresponsive peer: it closes the
// connection, which also ends that Write, and the connection is not reused.
func TestPoolConnCloseInterruptsStalledWrite(t *testing.T) {
	for _, version := range []int{Version4, Version6} {
		clientRaw, serverRaw := net.Pipe() // a write blocks until the peer reads
		headerRead := make(chan struct{})
		go func() {
			_, _ = serverRaw.Read(make([]byte, 64*1024)) // the request header, then nothing
			close(headerRead)
		}()

		pool := NewPool(func(ctx context.Context) (*Snell, error) {
			return StreamConnWithExporterIdentity(clientRaw, []byte("psk"), version, make([]byte, IdentityExporterLength)), nil
		})
		conn, err := pool.Get()
		if err != nil {
			t.Fatal(err)
		}
		pc := conn.(*PoolConn)
		if err := WriteHeaderWithReuse(pc, "example.com", 443, version, true); err != nil {
			t.Fatal(err)
		}
		pc.MarkReusable()
		<-headerRead

		writeDone := make(chan error, 1)
		go func() {
			_, err := pc.Write(make([]byte, 4096))
			writeDone <- err
		}()
		for {
			pc.ioMu.Lock()
			writing := pc.inFlight > 0
			pc.ioMu.Unlock()
			if writing {
				break
			}
			time.Sleep(time.Millisecond)
		}

		closeDone := make(chan struct{})
		go func() {
			_ = pc.Close()
			close(closeDone)
		}()
		select {
		case <-closeDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("v%d: Close is blocked behind the stalled Write", version)
		}
		select {
		case err := <-writeDone:
			if err == nil {
				t.Fatalf("v%d: the stalled Write succeeded after Close", version)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("v%d: the stalled Write is still blocked after Close", version)
		}
		_ = serverRaw.Close()
		_ = pool.Close()
	}
}

func TestPoolReturnDuringDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		late := &recordingConn{}
		ready := &Snell{Conn: &recordingConn{}}
		gate := make(chan struct{})
		p := NewPool(func(ctx context.Context) (*Snell, error) {
			<-gate
			return &Snell{Conn: late}, nil
		})
		defer p.Close()
		p.lastUse = time.Now()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		res := make(chan net.Conn, 1)
		go func() { c, _ := p.GetForUse(ctx); res <- c }()
		synctest.Wait()
		p.put(ready)
		synctest.Wait()
		select {
		case c := <-res:
			if c == nil || c.(*PoolConn).Snell != ready {
				t.Fatal("did not take the returned stream")
			}
			_ = c.Close()
		default:
			t.Error("request still blocked on new dial")
		}
		close(gate)
		synctest.Wait()
		if !late.closed {
			t.Error("late connection left open")
		}
	})
}

func TestPoolHandoffCancellation(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := make(chan struct{})
			p := NewPool(func(ctx context.Context) (*Snell, error) {
				defer close(stopped)
				<-ctx.Done()
				return nil, ctx.Err()
			})
			defer p.Close()
			p.lastUse = time.Now()
			res := make(chan error, 1)
			go func() { _, err := p.GetForUse(ctx); res <- err }()
			synctest.Wait()
			want := context.Canceled
			if shutdown {
				_ = p.Close()
				want = mpool.ErrClosed
			} else {
				cancel()
			}
			synctest.Wait()
			select {
			case err := <-res:
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
			default:
				t.Fatal("pending request did not return")
			}
			select {
			case <-stopped:
			default:
				t.Fatal("dial not canceled")
			}
		})
	}
}

func TestPoolHandoffDialWins(t *testing.T) {
	fresh := &Snell{Conn: &recordingConn{}}
	p := NewPool(func(context.Context) (*Snell, error) { return fresh, nil })
	defer p.Close()
	p.lastUse = time.Now()
	c, err := p.GetForUse(context.Background())
	if err != nil || c.(*PoolConn).Snell != fresh {
		t.Fatalf("new dial: %v", err)
	}
	defer c.Close()
	spare := &Snell{Conn: &recordingConn{}}
	p.put(spare)
	next, err := p.GetForUse(context.Background())
	if err != nil || next.(*PoolConn).Snell != spare {
		t.Fatalf("idle handoff: %v", err)
	}
	defer next.Close()
}

func TestPoolHandoffSimultaneous(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		fresh, spare := &recordingConn{}, &recordingConn{}
		p := NewPool(func(context.Context) (*Snell, error) {
			<-gate
			return &Snell{Conn: fresh}, nil
		})
		defer p.Close()
		p.lastUse = time.Now()
		res := make(chan net.Conn, 1)
		go func() { c, _ := p.GetForUse(context.Background()); res <- c }()
		go func() { <-gate; p.put(&Snell{Conn: spare}) }()
		synctest.Wait()
		close(gate)
		synctest.Wait()
		c := <-res
		if c == nil {
			t.Fatal("no winner")
		}
		defer c.Close()
		switch c.(*PoolConn).Conn {
		case spare:
			if spare.closed || !fresh.closed || p.pool.Idle() != 0 {
				t.Fatal("returned connection must be exclusively owned and the losing dial closed")
			}
		case fresh:
			if fresh.closed || spare.closed || p.pool.Idle() != 1 {
				t.Fatal("winning dial must stay open and the returned connection be queued once")
			}
		default:
			t.Fatal("unexpected connection")
		}
	})
}

func TestPoolHandoffBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		p := NewPool(func(context.Context) (*Snell, error) {
			<-gate
			return &Snell{Conn: &recordingConn{}}, nil
		})
		defer p.Close()
		ctx := context.Background()
		p.lastUse = time.Now()
		res := make(chan net.Conn, 1)
		get := func() { c, _ := p.GetForUse(ctx); res <- c }
		go get()
		synctest.Wait()
		p.put(&Snell{Conn: &recordingConn{}})
		c := <-res
		defer c.Close()
		go get()
		synctest.Wait()
		p.put(&Snell{Conn: &recordingConn{}})
		synctest.Wait()
		if len(res) != 0 || p.pool.Idle() != 1 {
			t.Errorf("a second return displaced another dial in the same burst")
		}
		close(gate)
		next := <-res
		defer next.Close()
		time.Sleep(defaultIdleAge + time.Second)
		p.WarmAfterIdle(ctx, 1, time.Second)
		synctest.Wait()
		if p.handoffUsed {
			t.Fatal("handoff budget did not reset after idle")
		}
	})
}
