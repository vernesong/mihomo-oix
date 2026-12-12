package route

import (
	"bufio"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/sing/common/buf"
)

// The interval is checked before the upgrade: a ticker panics on a non-positive one, and a
// hijacked connection can no longer carry the error response.
func TestConnectionsRejectsInvalidInterval(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(getConnections))
	defer server.Close()

	for _, interval := range []string{"0", "-5", "soon"} {
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("GET /connections?interval=" + interval + " HTTP/1.1\r\nHost: x\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"))
		status, err := bufio.NewReader(conn).ReadString('\n')
		_ = conn.Close()
		if err != nil || !strings.Contains(status, " 400 ") {
			t.Fatalf("interval %q answered %q, %v; want 400 before the upgrade", interval, strings.TrimSpace(status), err)
		}
	}
}

type smartTestConn struct{}

func (smartTestConn) Read(b []byte) (int, error)       { return 0, nil }
func (smartTestConn) Write(b []byte) (int, error)      { return len(b), nil }
func (smartTestConn) Close() error                     { return nil }
func (smartTestConn) LocalAddr() net.Addr              { return nil }
func (smartTestConn) RemoteAddr() net.Addr             { return nil }
func (smartTestConn) SetDeadline(time.Time) error      { return nil }
func (smartTestConn) SetReadDeadline(time.Time) error  { return nil }
func (smartTestConn) SetWriteDeadline(time.Time) error { return nil }
func (smartTestConn) Chains() C.Chain                  { return C.Chain{"smart", "node"} }
func (smartTestConn) ProviderChains() C.Chain          { return nil }
func (smartTestConn) AppendToChains(C.ProxyAdapter)    {}
func (smartTestConn) RemoteDestination() string        { return "" }
func (smartTestConn) ReadBuffer(b *buf.Buffer) error   { return nil }
func (smartTestConn) WriteBuffer(b *buf.Buffer) error  { b.Release(); return nil }

// DELETE /connections/smart/{id} marks a live connection while GET /connections reads it;
// run with -race.
func TestSmartBlockWhileListingConnections(t *testing.T) {
	metadata := &C.Metadata{
		NetWork: C.TCP, Type: C.HTTP, SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 5000,
		Host: "example.com", DstPort: 443,
	}
	metadata.SmartBlock.Track()
	tracker := statistic.NewTCPTracker(smartTestConn{}, statistic.DefaultManager, metadata, nil, 0, 0, false)
	defer tracker.Close()
	handler := connectionRouter()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 200 {
			_, _ = json.Marshal(statistic.DefaultManager.Snapshot())
		}
	}()
	go func() {
		defer wg.Done()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/smart/"+tracker.ID(), nil))
	}()
	wg.Wait()
	if !metadata.SmartBlock.Blocked() {
		t.Fatalf("smartBlock = %q after DELETE /connections/smart/{id}", metadata.SmartBlock)
	}
}
