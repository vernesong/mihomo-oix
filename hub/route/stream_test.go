package route

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

// A stream must end when its client goes away, also when it has nothing to write: a /logs
// client at a level nothing is logged at (silent, or error on a quiet process) used to
// leave the handler, its log subscription and the connection behind for good.
func TestStreamsEndWhenTheClientLeaves(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		ws      bool
		handler http.HandlerFunc
	}{
		{"logs info over http", "level=info", false, getLogs},
		{"logs silent over http", "level=silent", false, getLogs},
		{"logs silent over websocket", "level=silent", true, getLogs},
		{"logs error over websocket while only info is logged", "level=error", true, getLogs},
		{"connections with a long interval", "interval=3600000", true, getConnections},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				tc.handler(w, r)
			}))
			// httptest.Server.Close waits for running handlers; it would hang on a leak.
			defer server.Listener.Close()

			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			request := "GET /stream?" + tc.query + " HTTP/1.1\r\nHost: x\r\n"
			if tc.ws {
				request += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
			}
			if _, err := conn.Write([]byte(request + "\r\n")); err != nil {
				t.Fatal(err)
			}
			if tc.ws {
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				status, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil || !strings.Contains(status, " 101 ") {
					t.Fatalf("upgrade answered %q, %v", status, err)
				}
			} else {
				time.Sleep(200 * time.Millisecond) // let the handler subscribe
			}
			_ = conn.Close()

			// the process keeps logging at info, as a running core does
			tick := time.NewTicker(50 * time.Millisecond)
			defer tick.Stop()
			deadline := time.After(3 * time.Second)
			for {
				select {
				case <-done:
					return
				case <-tick.C:
					log.Infoln("routine info line")
				case <-deadline:
					t.Fatalf("%s: handler still running 3s after its client closed the connection", tc.name)
				}
			}
		})
	}
}

func TestControllerServerBoundsIdleClients(t *testing.T) {
	server := newControllerServer(http.HandlerFunc(hello))
	if server.ReadHeaderTimeout <= 0 || server.IdleTimeout <= 0 {
		t.Fatalf("header timeout %v, idle timeout %v", server.ReadHeaderTimeout, server.IdleTimeout)
	}
	if server.ReadTimeout != 0 || server.WriteTimeout != 0 {
		t.Fatal("read or write timeouts would cut the streaming endpoints")
	}
}
