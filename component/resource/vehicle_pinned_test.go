package resource

import (
	"context"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inner"

	"github.com/metacubex/http"
)

// pinnedProxyTunnel stands in for the running tunnel: every inner connection is relayed to
// the "proxy egress" server, recording which outbound the caller asked for.
type pinnedProxyTunnel struct {
	C.Tunnel
	egress  string
	special atomic.Value
}

func (t *pinnedProxyTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	t.special.Store(metadata.SpecialProxy)
	defer conn.Close()
	remote, err := net.Dial("tcp", t.egress)
	if err != nil {
		return
	}
	defer remote.Close()
	go func() { _, _ = io.Copy(remote, conn) }()
	_, _ = io.Copy(conn, remote)
}

// A provider pinned to a proxy is fetched through it only: a direct request alongside
// would carry its token and the device's address to the origin.
func TestPinnedProviderIsFetchedOnlyThroughItsProxy(t *testing.T) {
	var directHits atomic.Int64
	origin := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		directHits.Add(1)
		_, _ = io.WriteString(w, "proxies: []")
	}))
	defer origin.Close()
	viaProxy := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(w, "proxies: []")
	}))
	defer viaProxy.Close()

	tun := &pinnedProxyTunnel{egress: viaProxy.Listener.Addr().String()}
	old := inner.GetTunnel()
	inner.New(tun)
	defer inner.New(old)

	url := origin.URL + "/sub?token=SECRET"
	vehicle := NewHTTPVehicle(url, filepath.Join(t.TempDir(), "p.yaml"), "my-proxy", http.Header{"Authorization": {"Bearer SECRET"}}, 5*time.Second, 0)
	if _, _, err := vehicle.Read(context.Background(), utils.HashType{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := tun.special.Load(); got != "my-proxy" {
		t.Fatalf("the tunnel was asked for proxy %v", got)
	}
	if directHits.Load() > 0 {
		t.Fatalf("provider pinned to proxy %q was also fetched directly (%d request(s) with its token)", "my-proxy", directHits.Load())
	}
}
