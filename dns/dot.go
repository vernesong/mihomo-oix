package dns

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"runtime"
	"sync"

	"github.com/metacubex/mihomo/common/deque"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"

	"github.com/metacubex/tls"
	D "github.com/miekg/dns"
)

const maxOldDotConns = 8

type dnsOverTLS struct {
	dialAddress    string
	port           string
	host           string
	dialer         dialer.NetDialer
	bootstrap      resolver.Resolver
	skipCertVerify bool
	nameCertVerify string
	disableReuse   bool
	zeroTrust      bool
	rootCAs        *x509.CertPool

	access      sync.Mutex
	generation  uint64
	connections deque.Deque[net.Conn] // LIFO
}

var _ dnsClient = (*dnsOverTLS)(nil)

// Address implements dnsClient
func (t *dnsOverTLS) Address() string {
	return fmt.Sprintf("tls://%s", net.JoinHostPort(t.host, t.port))
}

func (t *dnsOverTLS) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var conn net.Conn
		var generation uint64
		if !t.disableReuse {
			t.access.Lock()
			generation = t.generation
			if t.connections.Len() > 0 {
				conn = t.connections.PopBack()
			}
			t.access.Unlock()
		}

		reused := conn != nil
		if !reused {
			var err error
			conn, err = t.dialContext(ctx)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				return nil, err
			}
		}

		msg, err := exchangeOnConn(ctx, m, conn, !t.disableReuse)
		if err != nil && reused {
			continue // Only a failed pooled connection can trigger a retry.
		}
		if err == nil && !t.disableReuse {
			t.putConn(conn, generation)
		}
		return msg, err
	}
}

func (t *dnsOverTLS) putConn(conn net.Conn, generation uint64) {
	t.access.Lock()
	defer t.access.Unlock()
	// Finish in-flight exchanges without repopulating a pool after reset.
	if generation != t.generation {
		go conn.Close()
		return
	}
	if t.connections.Len() >= maxOldDotConns {
		old := t.connections.PopFront()
		go old.Close()
	}
	t.connections.PushBack(conn)
}

func (t *dnsOverTLS) dialContext(ctx context.Context) (net.Conn, error) {
	address := net.JoinHostPort(t.host, t.port)
	if t.dialAddress != "" {
		address = t.dialAddress
	}
	if d, ok := t.dialer.(*oixDialer); ok {
		return d.dialTLS(ctx, "tcp", address, t.handshake)
	}
	conn, err := t.dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	secure, err := t.handshake(ctx, conn)
	if err != nil {
		_ = conn.Close()
	}
	return secure, err
}

func (t *dnsOverTLS) handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	tlsConfig, err := ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			ServerName:         t.host,
			InsecureSkipVerify: t.skipCertVerify,
		},
		NameCertVerify: t.nameCertVerify,
		ZeroTrust:      t.zeroTrust,
	})
	if err != nil {
		return nil, err
	}
	if t.rootCAs != nil {
		tlsConfig.RootCAs = t.rootCAs
	}
	tlsConn := tls.Client(conn, tlsConfig)
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tlsConn, nil
}

func (t *dnsOverTLS) ResetConnection() {
	if t.bootstrap != nil {
		t.bootstrap.ClearCache()
	}
	if !t.disableReuse {
		t.access.Lock()
		t.generation++
		for t.connections.Len() > 0 {
			oldConn := t.connections.PopFront()
			go oldConn.Close() // close in a new goroutine, not blocking the current task
		}
		t.access.Unlock()
	}
}

func (t *dnsOverTLS) Close() error {
	runtime.SetFinalizer(t, nil)
	t.ResetConnection()
	return nil
}

func newDoTClient(addr string, dial dialer.NetDialer, params map[string]string) *dnsOverTLS {
	host, port, _ := net.SplitHostPort(addr)
	c := &dnsOverTLS{
		port:   port,
		host:   host,
		dialer: dial,
	}
	c.connections.SetBaseCap(maxOldDotConns)
	if params["skip-cert-verify"] == "true" {
		c.skipCertVerify = true
	}
	c.nameCertVerify = params["name-cert-verify"]
	if params["disable-reuse"] == "true" {
		c.disableReuse = true
	}
	runtime.SetFinalizer(c, (*dnsOverTLS).Close)
	return c
}
