package tproxy

import (
	"errors"
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/pool"
	C "github.com/metacubex/mihomo/constant"
)

type packet struct {
	pc        net.PacketConn
	lAddr     netip.AddrPort
	buf       []byte
	tunnel    C.Tunnel
	additions []inbound.Addition
}

func (c *packet) Data() []byte {
	return c.buf
}

// WriteBack opens a new socket binding `addr` to write UDP packet back
func (c *packet) WriteBack(b []byte, addr net.Addr) (n int, err error) {
	rAddr := addr.(*net.UDPAddr).AddrPort() // tunnel's handleUDPToLocal will ensure addr is *net.UDPAddr
	tc, err := createOrGetLocalConn(rAddr, c.lAddr, c.tunnel, c.additions...)
	if err != nil {
		return
	}
	n, err = tc.Write(b)
	return
}

// LocalAddr returns the source IP/Port of UDP Packet
func (c *packet) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(c.lAddr)
}

func (c *packet) Drop() {
	_ = pool.Put(c.buf)
	c.buf = nil
}

func (c *packet) InAddr() net.Addr {
	return c.pc.LocalAddr()
}

func createOrGetLocalConn(rAddr, lAddr netip.AddrPort, tunnel C.Tunnel, additions ...inbound.Addition) (*net.UDPConn, error) {
	local, remote := lAddr.String(), rAddr.String()
	table := tunnel.NatTable()
	conn, loaded, err := table.GetOrCreateLocalConn(local, remote, func() (*net.UDPConn, error) {
		return dialUDP("udp", rAddr, lAddr)
	})
	if err != nil || loaded {
		return conn, err
	}
	go func() {
		for {
			buf := pool.Get(pool.UDPBufferSize)
			n, err := conn.Read(buf)
			if err != nil {
				_ = pool.Put(buf)
				if !errors.Is(err, net.ErrClosed) {
					table.DeleteLocalConn(local, remote, conn)
				}
				return
			}
			table.TouchLocalConn(local, remote, conn)
			handlePacketConn(conn, tunnel, buf[:n], lAddr, rAddr, additions...)
		}
	}()
	return conn, nil
}
