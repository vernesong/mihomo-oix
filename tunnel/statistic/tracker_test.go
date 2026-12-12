package statistic

import (
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/sing/common/buf"
)

// sizedConn reports n bytes for every read and write.
type sizedConn struct{ n atomic.Int64 }

func (c *sizedConn) Read(b []byte) (int, error)         { return int(c.n.Load()), nil }
func (c *sizedConn) Write(b []byte) (int, error)        { return len(b), nil }
func (c *sizedConn) Close() error                       { return nil }
func (c *sizedConn) LocalAddr() net.Addr                { return nil }
func (c *sizedConn) RemoteAddr() net.Addr               { return nil }
func (c *sizedConn) SetDeadline(t time.Time) error      { return nil }
func (c *sizedConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *sizedConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *sizedConn) Chains() C.Chain                    { return nil }
func (c *sizedConn) ProviderChains() C.Chain            { return nil }
func (c *sizedConn) AppendToChains(C.ProxyAdapter)      {}
func (c *sizedConn) RemoteDestination() string          { return "" }
func (c *sizedConn) ReadBuffer(b *buf.Buffer) error {
	_, err := b.ReadOnceFrom(c)
	return err
}
func (c *sizedConn) WriteBuffer(b *buf.Buffer) error { b.Release(); return nil }

func testMetadata(smartTarget string) *C.Metadata {
	return &C.Metadata{
		NetWork: C.TCP, Type: C.HTTP, SmartTarget: smartTarget,
		SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 5000,
		Host: "example.com", DstPort: 443,
	}
}

// The peak rate is read once the connection closes: a small read after a quiet second
// must not replace it with the rate of that second.
func TestTrackerKeepsPeakRate(t *testing.T) {
	conn := &sizedConn{}
	conn.n.Store(8 << 20)
	tracker := NewTCPTracker(conn, &Manager{}, testMetadata(""), nil, 0, 0, false)
	defer tracker.Close()

	buf := make([]byte, 1)
	_, _ = tracker.Read(buf)
	peak := tracker.MaxDownloadRate.Load()
	if peak <= 0 {
		t.Fatalf("no rate after 8 MiB: %d", peak)
	}

	time.Sleep(1100 * time.Millisecond) // longer than the rate window
	conn.n.Store(100)
	_, _ = tracker.Read(buf)
	if got := tracker.MaxDownloadRate.Load(); got < peak {
		t.Fatalf("the peak rate fell from %d to %d B/s after a 100 byte read", peak, got)
	}
}

// Every live connection of a Smart target must be found by RangeSmartTarget: the group
// closes them through it when the target moves to another node.
func TestSmartTargetJoinIsAlwaysVisible(t *testing.T) {
	m := &Manager{}
	const target = "DomainSuffix [example.com]"
	var lost atomic.Int64
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			conn := &sizedConn{}
			for i := range 20000 {
				tracker := NewTCPTracker(conn, m, testMetadata(target), nil, 0, 0, false)
				id, found := tracker.ID(), false
				m.RangeSmartTarget(target, func(got string) bool {
					found = got == id
					return !found
				})
				if !found {
					lost.Add(1)
				}
				_ = tracker.Close()
				if i%64 == 0 {
					runtime.Gosched()
				}
			}
		})
	}
	workers.Wait()
	if n := lost.Load(); n != 0 {
		t.Fatalf("%d live connections were not visible", n)
	}
	if !m.smartTarget.IsEmpty() {
		t.Fatal("targets remain after every connection left")
	}
}
