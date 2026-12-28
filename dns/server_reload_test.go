package dns

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

type reloadAnswer int

func (code reloadAnswer) ServeMsg(_ context.Context, q *D.Msg) (*D.Msg, error) {
	return new(D.Msg).SetRcode(q, int(code)), nil
}

type reloadWriter struct {
	D.ResponseWriter
	code int
}

func (w *reloadWriter) WriteMsg(msg *D.Msg) error {
	w.code = msg.Rcode
	return nil
}

func TestServerServiceReload(t *testing.T) {
	s := new(Server)
	s.SetService(reloadAnswer(D.RcodeSuccess))
	handler := s.UDPHandler()
	q := new(D.Msg).SetQuestion("reload.example.", D.TypeA)
	w := new(reloadWriter)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 100 {
			s.SetService(reloadAnswer(i % 2))
		}
	})
	for range 100 {
		handler.ServeDNS(w, q)
	}
	wg.Wait()
	handler.ServeDNS(w, q)
	if w.code != 1 {
		t.Fatalf("old handler missed the new service: %d", w.code)
	}
	s.SetService(nil)
	handler.ServeDNS(w, q)
	if w.code != D.RcodeServerFailure {
		t.Fatalf("stopped server returned %d", w.code)
	}
}

type delayedBind struct {
	net.PacketConn
	net.Listener
	entered chan struct{}
	wait    chan struct{}
	closed  chan string
}

type (
	latePacket   struct{ *delayedBind }
	lateListener struct{ *delayedBind }
)

func (l latePacket) Close() error {
	err := l.PacketConn.Close()
	l.closed <- "udp"
	return err
}

func (l lateListener) Close() error {
	err := l.Listener.Close()
	l.closed <- "tcp"
	return err
}

func (b *delayedBind) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	b.entered <- struct{}{}
	<-b.wait
	return latePacket{b}, nil
}

func (b *delayedBind) Listen(context.Context, string, string) (net.Listener, error) {
	b.entered <- struct{}{}
	<-b.wait
	return lateListener{b}, nil
}

func TestServerDiscardsLateListeners(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	addr := tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	b := &delayedBind{udp, tcp, make(chan struct{}, 2), make(chan struct{}), make(chan string, 2)}
	ReCreateServer(addr, b, reloadAnswer(0))
	for range 2 {
		select {
		case <-b.entered:
		case <-time.After(3 * time.Second):
			close(b.wait)
			t.Fatal("listeners did not start")
		}
	}
	ReCreateServer("", nil, nil)
	// Restart before the first generation returns the sockets it already owns.
	ReCreateServer(addr, &net.ListenConfig{}, reloadAnswer(D.RcodeRefused))
	defer ReCreateServer("", nil, nil)
	close(b.wait)
	for pending := map[string]bool{"tcp": true, "udp": true}; len(pending) > 0; {
		select {
		case network := <-b.closed:
			delete(pending, network)
		case <-time.After(3 * time.Second):
			t.Fatalf("late listeners still open after stop: %v", pending)
		}
	}

	for _, network := range []string{"tcp", "udp"} {
		client := D.Client{Net: network, Timeout: 200 * time.Millisecond}
		q := new(D.Msg).SetQuestion("reload.example.", D.TypeA)
		deadline := time.Now().Add(3 * time.Second)
		for {
			reply, _, err := client.Exchange(q, addr)
			if err == nil && reply.Rcode == D.RcodeRefused {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("replacement %s listener not serving: %v, %v", network, reply, err)
			}
			time.Sleep(time.Millisecond)
		}
	}
}
