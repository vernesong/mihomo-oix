package dialer

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/tfo-go"
)

var DisableTFO = false

type tfoConn struct {
	mu         sync.Mutex
	firstWrite sync.Mutex
	conn       net.Conn
	closed     bool
	dialed     chan struct{}
	cancel     context.CancelFunc
	ctx        context.Context
	dialFn     func(ctx context.Context, earlyData []byte) (net.Conn, error)
}

func (c *tfoConn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

func (c *tfoConn) Read(b []byte) (int, error) {
	if conn := c.current(); conn != nil {
		return conn.Read(b)
	}
	select {
	case <-c.ctx.Done():
		return 0, io.ErrUnexpectedEOF
	case <-c.dialed:
		return c.current().Read(b)
	}
}

func (c *tfoConn) Write(b []byte) (int, error) {
	if conn := c.current(); conn != nil {
		return conn.Write(b)
	}
	c.firstWrite.Lock()
	defer c.firstWrite.Unlock()
	c.mu.Lock()
	conn, closed := c.conn, c.closed
	c.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	if conn != nil {
		return conn.Write(b)
	}
	// Close must be able to cancel a blocked dial. A late successful dial
	// never publishes a live connection after the caller has gone away.
	conn, err := c.dialFn(c.ctx, b)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return 0, io.ErrClosedPipe
	}
	c.conn = conn
	close(c.dialed)
	c.mu.Unlock()
	return len(b), nil
}

func (c *tfoConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	c.cancel()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (c *tfoConn) LocalAddr() net.Addr {
	if c.current() == nil {
		return &net.TCPAddr{}
	}
	return c.current().LocalAddr()
}

func (c *tfoConn) RemoteAddr() net.Addr {
	if c.current() == nil {
		return &net.TCPAddr{}
	}
	return c.current().RemoteAddr()
}

func (c *tfoConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *tfoConn) SetReadDeadline(t time.Time) error {
	if c.current() == nil {
		return nil
	}
	return c.current().SetReadDeadline(t)
}

func (c *tfoConn) SetWriteDeadline(t time.Time) error {
	if c.current() == nil {
		return nil
	}
	return c.current().SetWriteDeadline(t)
}

func (c *tfoConn) Upstream() any { return c.current() }

func (c *tfoConn) NeedAdditionalReadDeadline() bool {
	return c.current() == nil
}

func (c *tfoConn) NeedHandshake() bool {
	return c.current() == nil
}

func (c *tfoConn) ReaderReplaceable() bool {
	return c.current() != nil
}

func (c *tfoConn) WriterReplaceable() bool {
	return c.current() != nil
}

// The connection dials on first Write, after the caller may cancel its dial context.
// Keep the existing independent timeout, canceled when the connection closes.
func dialTFO(_ context.Context, netDialer net.Dialer, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultTCPTimeout)
	dialer := tfo.Dialer{Dialer: netDialer, DisableTFO: false}
	return &tfoConn{
		dialed: make(chan struct{}),
		cancel: cancel,
		ctx:    ctx,
		dialFn: func(ctx context.Context, earlyData []byte) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address, earlyData)
		},
	}, nil
}
