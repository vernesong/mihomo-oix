package net

import (
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type limitedListener struct {
	net.Listener
	failures int
	calls    int
	conn     net.Conn
}

func (l *limitedListener) Accept() (net.Conn, error) {
	l.calls++
	if l.failures > 0 {
		l.failures--
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	if l.conn != nil {
		return l.conn, nil
	}
	return nil, net.ErrClosed
}

func TestAcceptResourceBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var closed atomic.Bool
		l := &limitedListener{failures: 10}
		start := time.Now()
		_, err := AcceptWithRetry(l, &closed)
		if !errors.Is(err, net.ErrClosed) || l.calls != 11 || time.Since(start) != 3275*time.Millisecond {
			t.Fatalf("accept: %v, %d calls in %s", err, l.calls, time.Since(start))
		}
		l.failures = 5
		time.AfterFunc(time.Millisecond, func() { closed.Store(true) })
		_, err = AcceptWithRetry(l, &closed)
		if !errors.Is(err, net.ErrClosed) || l.calls != 12 {
			t.Fatal("retried after close")
		}
	})
}

func TestAcceptResetsAfterSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var closed atomic.Bool
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		l := &limitedListener{conn: a}
		for range 2 {
			l.failures = 1
			start := time.Now()
			c, err := AcceptWithRetry(l, &closed)
			if err != nil || c != a || time.Since(start) != 5*time.Millisecond {
				t.Fatalf("unexpected accept: %v in %s", err, time.Since(start))
			}
		}
	})
}
