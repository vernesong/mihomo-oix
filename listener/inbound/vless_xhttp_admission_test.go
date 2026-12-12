package inbound_test

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
)

// Darwin can reset completed loopback dials before Accept when HTTP/1
// opens separate upload and download connections. Limit only pending dials:
// a slot is released before the handshake or any application bytes are sent.
type vlessTestAdmission struct {
	C.InboundListenConfig
	pending, accepted chan struct{}
	done              <-chan struct{}
	cancel            context.CancelFunc
}

func vlessXHTTPTestAdmission(t *testing.T, in *inbound.VlessOption, out outbound.VlessOption) *vlessTestAdmission {
	if runtime.GOOS != "darwin" || out.Network != "xhttp" || len(out.ALPN) != 1 || out.ALPN[0] != "http/1.1" {
		return nil
	}
	switch out.XHTTPOpts.Mode {
	case "stream-up", "packet-up", "auto", "": // auto uses packet-up in the H1 fixtures
	default:
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	const maxPending = 32
	a := &vlessTestAdmission{
		InboundListenConfig: in.ListenConfig(),
		pending:             make(chan struct{}, maxPending),
		accepted:            make(chan struct{}, maxPending),
		done:                ctx.Done(),
		cancel:              cancel,
	}
	in.ListenConfigForAPI = a
	return a
}

func (a *vlessTestAdmission) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	ln, err := a.InboundListenConfig.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return vlessAdmissionListener{ln, a}, nil
}

type vlessAdmissionListener struct {
	net.Listener
	a *vlessTestAdmission
}

func (l vlessAdmissionListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	select {
	case l.a.accepted <- struct{}{}:
		return conn, nil
	case <-l.a.done:
		_ = conn.Close()
		return nil, net.ErrClosed
	}
}

func (l vlessAdmissionListener) Close() error {
	l.a.cancel()
	return l.Listener.Close()
}

type vlessAdmissionDialer struct {
	C.Dialer
	a       *vlessTestAdmission
	address string
}

func (d vlessAdmissionDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if address != d.address || !strings.HasPrefix(network, "tcp") {
		return d.Dialer.DialContext(ctx, network, address)
	}
	select {
	case d.a.pending <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.a.done:
		return nil, net.ErrClosed
	}
	defer func() { <-d.a.pending }()
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	select {
	case <-d.a.accepted:
		return conn, nil
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	case <-d.a.done:
		_ = conn.Close()
		return nil, net.ErrClosed
	}
}
