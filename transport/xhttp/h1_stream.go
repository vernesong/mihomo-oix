package xhttp

import (
	"context"
	"io"
	"net"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
)

// HTTP/1 can detect a dead socket while its write loop is waiting for more
// request body. RoundTrip cannot report that error until the write loop exits.
// Signal the streaming body on the particular socket selected by the transport.
type h1SocketLife struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (s h1SocketLife) onH1Close(f func()) func() bool { return context.AfterFunc(s.ctx, f) }

type h1StreamConn struct {
	net.Conn
	h1SocketLife
}

func (c h1StreamConn) Close() error {
	c.cancel()
	return c.Conn.Close()
}

// The transport recognizes TLS by interface; retain its handshake, state and
// underlying NetConn, without labelling plaintext as TLS.
type h1StreamTLSConn struct {
	http.TLSConn
	h1SocketLife
}

func (c h1StreamTLSConn) Close() error {
	c.cancel()
	return c.TLSConn.Close()
}

func watchH1StreamConn(conn net.Conn) net.Conn {
	ctx, cancel := context.WithCancel(context.Background())
	life := h1SocketLife{ctx, cancel}
	if tlsConn, ok := conn.(http.TLSConn); ok {
		return &h1StreamTLSConn{tlsConn, life}
	}
	return &h1StreamConn{conn, life}
}

// A 2xx response can finish before the HTTP/1 transport has consumed the
// upload. Its request writer, not the response headers, owns this watch.
type h1UploadWatch struct {
	result chan error
	stop   func() bool
}

func (w *h1UploadWatch) report(err error) {
	select {
	case w.result <- err:
	default:
	}
}

func watchH1StreamUpload(req *http.Request, writer *io.PipeWriter) (*http.Request, func() error) {
	var upload *h1UploadWatch
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c, ok := info.Conn.(interface{ onH1Close(func()) func() bool }); ok {
				// GotConn runs before the H1 transport dispatches this
				// non-replayable body to its write loop.
				w := &h1UploadWatch{result: make(chan error, 1)}
				w.stop = c.onH1Close(func() {
					w.report(net.ErrClosed)
					// End the body normally so a body-read error does not
					// replace the original RoundTrip error.
					_ = writer.Close()
				})
				upload = w
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if upload != nil {
				upload.stop()
				upload.report(info.Err)
			}
		},
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), func() error {
		if upload == nil { // HTTP/2 and HTTP/3 can finish the response independently.
			return nil
		}
		defer upload.stop()
		select {
		case err := <-upload.result:
			if req.Context().Err() == nil {
				return err
			}
		case <-req.Context().Done():
		}
		// The client canceled first; release the writer before detaching its socket watch.
		_ = writer.Close()
		return nil
	}
}
