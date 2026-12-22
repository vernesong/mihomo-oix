package callback_test

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
)

// A client that half-closes against a remote that never closes its side must not leave
// the relay open forever when wrapped with a close callback (used by DIRECT's loopback
// detector and the Smart group's metrics).
func TestCloseCallbackConnEndsHalfClosedRelay(t *testing.T) {
	var wg sync.WaitGroup
	defer wg.Wait()

	stopOrigin := make(chan struct{})
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(stopOrigin)
		_ = origin.Close()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_, _ = io.ReadAll(c) // until the client's half-close
				<-stopOrigin
			}()
		}
	}()

	inbound, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()

	var callbacks atomic.Int32
	relayDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(relayDone)
		left, err := inbound.Accept()
		if err != nil {
			return
		}
		raw, err := net.Dial("tcp", origin.Addr().String())
		if err != nil {
			t.Error(err)
			_ = left.Close()
			return
		}
		// the outbound wrapper has no CloseWrite method of its own
		right := callback.NewCloseCallbackConn(outbound.NewConn(raw, outbound.NewDirect()), func() { callbacks.Add(1) })
		N.Relay(left, right)
	}()

	client, err := net.Dial("tcp", inbound.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish after client half-close")
	}
	if n := callbacks.Load(); n != 1 {
		t.Fatalf("close callback ran %d times, want once", n)
	}
}
