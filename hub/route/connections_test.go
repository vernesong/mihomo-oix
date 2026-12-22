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

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/callback"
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

type usagePacketConn struct{ net.PacketConn }

func (usagePacketConn) Close() error                              { return nil }
func (usagePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (usagePacketConn) ReadFrom(b []byte) (int, net.Addr, error)  { return len(b), nil, nil }

func TestLocalTotalsByOutbound(t *testing.T) {
	m := &statistic.Manager{}
	leaf := outbound.NewDirectWithOption(outbound.DirectOption{Name: "custom"})
	group := outbound.NewBase(outbound.BaseOption{Name: "group", Type: C.Selector})
	tcp := callback.NewCloseCallbackConn(outbound.NewConn(smartTestConn{}, leaf), func() {})
	tcp.AppendToChains(group)
	direct := statistic.NewTCPTracker(tcp, m, &C.Metadata{}, nil, 2, 5, true)
	_, writers := direct.UnwrapWriter()
	writers[0](3)
	udp := callback.NewCloseCallbackPacketConn(outbound.NewPacketConn(usagePacketConn{}, leaf), func() {})
	udp.AppendToChains(group)
	packet := statistic.NewUDPTracker(udp, m, &C.Metadata{}, nil, 7, 11, true)
	_, _ = packet.WriteTo(make([]byte, 13), nil)
	_, _, _ = packet.ReadFrom(make([]byte, 17))
	_ = packet.Close()
	fake := outbound.NewBase(outbound.BaseOption{Name: "DIRECT", Type: C.Socks5})
	proxy := statistic.NewTCPTracker(outbound.NewConn(smartTestConn{}, fake), m, &C.Metadata{}, nil, 19, 23, true)
	_, _ = proxy.Write(make([]byte, 5))
	_ = proxy.Close()
	inner := statistic.NewTCPTracker(smartTestConn{}, m, &C.Metadata{}, nil, 1000, 1000, false)
	_, _ = inner.Write(make([]byte, 3))
	_ = inner.Close()
	s := m.Snapshot()
	if s.DirectUploadTotal != 25 || s.DirectDownloadTotal != 33 || s.ProxyUploadTotal != 24 || s.ProxyDownloadTotal != 23 || s.UploadTotal != 49 || s.DownloadTotal != 56 {
		t.Fatalf("local traffic snapshot %+v", s)
	}
	data, err := json.Marshal(trafficSample(m))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]int64
	if err = json.Unmarshal(data, &fields); err != nil || fields["upTotal"] != 49 || fields["downTotal"] != 56 || fields["directUploadTotal"] != 25 || fields["proxyDownloadTotal"] != 23 {
		t.Fatalf("traffic stream %s: %v", data, err)
	}
	m.ResetStatistic()
	_, _ = direct.Write(make([]byte, 9))
	_ = direct.Close()
	if up, down := m.Total(); up != 9 || down != 0 || m.Snapshot().DirectUploadTotal != 9 || m.Snapshot().ProxyUploadTotal != 0 {
		t.Fatalf("post-reset totals %d / %d", up, down)
	}
}
