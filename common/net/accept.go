package net

import (
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// AcceptWithRetry bounds retries when the OS runs out of sockets or memory.
// A successful accept starts the next call with no delay. Some wrapped
// listeners don't return net.ErrClosed when the owner shuts them down.
func AcceptWithRetry(l net.Listener, closed *atomic.Bool) (net.Conn, error) {
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		c, err := l.Accept()
		if err == nil || errors.Is(err, net.ErrClosed) || closed.Load() {
			return c, err
		}
		time.Sleep(delay)
		if closed.Load() {
			return nil, net.ErrClosed
		}
	}
}
