package dns

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tls"
	D "github.com/miekg/dns"
)

type client struct {
	addr   string
	dialer dialer.NetDialer
	schema string
}

var _ dnsClient = (*client)(nil)

// Address implements dnsClient
func (c *client) Address() string {
	return c.schema + "://" + c.addr
}

func (c *client) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	conn, err := c.dialer.DialContext(ctx, c.schema, c.addr)
	if err != nil {
		return nil, err
	}
	msg, err := exchangeOnConn(ctx, m, conn, false)
	if c.schema == "udp" && msg != nil && msg.Truncated {
		log.Debugln("[DNS] Truncated reply from %s for %s over UDP, retrying over TCP", c.addr, m.Question[0].String())
		tcp, err := c.dialer.DialContext(ctx, "tcp", c.addr)
		if err != nil {
			return msg, err
		}
		return exchangeOnConn(ctx, m, tcp, false)
	}
	return msg, err
}

// miekg/dns honors deadlines but not early cancellation. Only a completed
// exchange whose cancellation callback was stopped can return to a pool.
func exchangeOnConn(ctx context.Context, m *D.Msg, conn net.Conn, reuse bool) (*D.Msg, error) {
	stop := context.AfterFunc(ctx, func() {
		// Abort a canceled TLS read without waiting for a close-notify write.
		if secure, ok := conn.(*tls.Conn); ok {
			_ = secure.NetConn().Close()
			return
		}
		_ = conn.Close()
	})
	client := D.Client{UDPSize: 4096, Timeout: 5 * time.Second}
	msg, _, err := client.ExchangeWithConnContext(ctx, m, &D.Conn{Conn: conn, UDPSize: client.UDPSize})
	if !stop() {
		return nil, ctx.Err()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		msg, err = nil, ctxErr
	}
	if err != nil || !reuse {
		_ = conn.Close()
	}
	return msg, err
}

func (c *client) ResetConnection() {}

func newClient(addr, netType string, dial dialer.NetDialer) *client {
	schema := "udp"
	if strings.HasPrefix(netType, "tcp") {
		schema = "tcp"
	}
	return &client{addr: addr, dialer: dial, schema: schema}
}
