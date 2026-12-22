package dns

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

var (
	serverMu             sync.Mutex
	tcpBindMu, udpBindMu sync.Mutex
	address              string
	server               = &Server{}

	dnsDefaultTTL uint32 = 600
)

type Server struct {
	service   atomic.TypedValue[resolver.Service]
	tcpServer *D.Server
	udpServer *D.Server
}

type serverHandler struct {
	*Server
	isUDP bool
}

// ServeDNS implement D.Handler ServeDNS
func (s serverHandler) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	service := s.service.Load()
	var msg *D.Msg
	var err error
	if service != nil {
		msg, err = service.ServeMsg(context.Background(), r)
	}
	if err != nil || msg == nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		// does not matter if this write fails
		w.WriteMsg(m)
		return
	}
	if s.isUDP {
		// RFC 6891: fit the reply into the client's advertised buffer size,
		// setting the TC bit if records must be dropped; 512 when no OPT present
		msg.Truncate(resolver.RequestUDPSize(r))
	}
	msg.Compress = true
	w.WriteMsg(msg)
}

func (s *Server) UDPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: true}
}

func (s *Server) TCPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: false}
}

func (s *Server) SetService(service resolver.Service) {
	s.service.Store(service)
}

func ReCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service) {
	serverMu.Lock()
	defer serverMu.Unlock()

	if addr == address && service != nil {
		server.SetService(service)
		return
	}

	// Shutdown refuses a listener published just before ActivateAndServe
	// starts. Close its socket in that case so it cannot serve after stop.
	if tcp := server.tcpServer; tcp != nil && tcp.Shutdown() != nil {
		_ = tcp.Listener.Close()
	}

	if udp := server.udpServer; udp != nil && udp.Shutdown() != nil {
		_ = udp.PacketConn.Close()
	}

	server.SetService(nil)
	server = &Server{}
	address = ""

	if addr == "" || lc == nil || service == nil {
		return
	}

	var err error
	defer func() {
		if err != nil {
			log.Errorln("Start DNS server error: %s", err.Error())
		}
	}()

	_, port, err := net.SplitHostPort(addr)
	if port == "0" || port == "" || err != nil {
		return
	}

	address = addr
	server.SetService(service)
	go server.listen(addr, lc, true)
	go server.listen(addr, lc, false)
}

// Bind off the reload path. A replacement must wait for any unfinished bind
// of the same transport to close its stale socket before reusing the port.
func (s *Server) listen(addr string, lc C.InboundListenConfig, udp bool) {
	gate, network := &tcpBindMu, "TCP"
	if udp {
		gate, network = &udpBindMu, "UDP"
	}
	gate.Lock()
	defer gate.Unlock()
	if s.service.Load() == nil {
		return
	}

	srv := &D.Server{Addr: addr, Handler: serverHandler{Server: s, isUDP: udp}}
	var socket io.Closer
	var local net.Addr
	var err error
	if udp {
		srv.PacketConn, err = lc.ListenPacket(context.Background(), "udp", addr)
		if err == nil {
			if err := sockopt.UDPReuseaddr(srv.PacketConn); err != nil {
				log.Warnln("Failed to Reuse UDP Address: %s", err)
			}
			socket, local = srv.PacketConn, srv.PacketConn.LocalAddr()
		}
	} else {
		srv.Listener, err = lc.Listen(context.Background(), "tcp", addr)
		if err == nil {
			socket, local = srv.Listener, srv.Listener.Addr()
		}
	}
	if err != nil {
		log.Errorln("Start DNS server(%s) error: %s", network, err.Error())
		return
	}

	serverMu.Lock()
	defer serverMu.Unlock()
	if s != server {
		_ = socket.Close()
		return
	}
	if udp {
		s.udpServer = srv
	} else {
		s.tcpServer = srv
	}
	log.Infoln("DNS server(%s) listening at: %s", network, local.String())
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			_ = socket.Close()
		}
	}()
}
