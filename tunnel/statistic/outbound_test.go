package statistic_test

import (
	"net"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/buf"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

func TestTrafficSuccessfulTransfers(t *testing.T) {
	m := &statistic.Manager{}
	left, right := net.Pipe()
	defer right.Close()
	fallback := statistic.NewTCPTracker(outbound.NewConn(left, outbound.NewCompatible()), m, &C.Metadata{}, nil, 11, 17, true)
	fallback.Close()
	for _, reject := range []*outbound.Reject{outbound.NewReject(), outbound.NewRejectDrop()} {
		c, err := reject.DialContext(t.Context(), &C.Metadata{})
		if err != nil {
			t.Fatal(err)
		}
		tcp := statistic.NewTCPTracker(c, m, &C.Metadata{}, nil, 0, 0, true)
		if tcp.WriteBuffer(buf.As(make([]byte, 4096))) == nil || tcp.Info().UploadTotal.Load() != 0 {
			t.Fatal("failed write counted")
		}
		tcp.Close()
		pc, err := reject.ListenPacketContext(t.Context(), &C.Metadata{})
		if err != nil {
			t.Fatal(err)
		}
		udp := statistic.NewUDPTracker(pc, m, &C.Metadata{}, nil, 0, 0, true)
		if n, err := udp.WriteTo(make([]byte, 1200), &net.UDPAddr{}); err != nil || n != 1200 || udp.Info().UploadTotal.Load() != 0 {
			t.Fatalf("drop: n=%d err=%v total=%d", n, err, udp.Info().UploadTotal.Load())
		}
		udp.Close()
	}
	up, down := m.Total()
	totals := m.Totals()
	proxyUp, proxyDown := totals.ProxyUploadTotal, totals.ProxyDownloadTotal
	if up != 11 || down != 17 || proxyUp != 0 || proxyDown != 0 {
		t.Fatalf("all %d/%d proxy %d/%d", up, down, proxyUp, proxyDown)
	}
}
