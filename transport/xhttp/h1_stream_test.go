package xhttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
	"github.com/metacubex/tls"
)

func TestH1StreamUploadPeerCloseInterruptsBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return watchH1StreamConn(client), nil
		}}
		defer tr.CloseIdleConnections()
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		req, err := http.NewRequest(http.MethodPost, "http://unit.test/upload", pr)
		if err != nil {
			t.Fatal(err)
		}
		req, unwatch := watchH1StreamUpload(req, pw)
		result := make(chan error, 1)
		go func() {
			defer unwatch()
			resp, err := tr.RoundTrip(req)
			if resp != nil {
				resp.Body.Close()
			}
			result <- err
		}()
		received := make(chan error, 1)
		go func() {
			in, err := http.ReadRequest(bufio.NewReader(peer))
			if err == nil {
				var b [1]byte
				_, err = io.ReadFull(in.Body, b[:])
				if err == nil && b[0] != 'x' {
					t.Errorf("unexpected first body byte: %x", b)
				}
			}
			received <- err
		}()
		if _, err := pw.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := <-received; err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // The write loop is waiting for a second body chunk.
		peer.Close()    // No more writes or client-side cancellation.
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, io.EOF) {
				t.Fatalf("POST must retain the peer read error, got %v instead of EOF", err)
			}
		default:
			t.Error("HTTP/1 round trip is still blocked on the open upload body after peer close")
		}
	})
}

func TestH1StreamUploadOnlyWatchesAssignedSocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, pa := net.Pipe()
		b, pb := net.Pipe()
		defer pa.Close()
		defer pb.Close()
		watched, unrelated := watchH1StreamConn(a), watchH1StreamConn(b)
		defer watched.Close()
		defer unrelated.Close()
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		req, err := http.NewRequest(http.MethodPost, "http://unit.test/upload", pr)
		if err != nil {
			t.Fatal(err)
		}
		req, unwatch := watchH1StreamUpload(req, pw)
		httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: watched})
		checkOpen := func() {
			t.Helper()
			go func() { _, _ = pw.Write([]byte("x")) }()
			var b [1]byte
			if _, err := io.ReadFull(pr, b[:]); err != nil || b[0] != 'x' {
				t.Fatalf("unrelated or released observer closed the body: %q, %v", b, err)
			}
		}
		unrelated.Close()
		synctest.Wait()
		checkOpen()
		httptrace.ContextClientTrace(req.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		if err := unwatch(); err != nil {
			t.Fatal(err)
		}
		watched.Close()
		synctest.Wait()
		checkOpen()
	})
}

var errH1TestHandshake = errors.New("test TLS handshake")

type h1TestTLSConn struct{ net.Conn }

func (c h1TestTLSConn) NetConn() net.Conn                    { return c.Conn }
func (h1TestTLSConn) HandshakeContext(context.Context) error { return errH1TestHandshake }
func (h1TestTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{ServerName: "unit.test"}
}

func TestH1StreamConnPreservesTLSInterface(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := watchH1StreamConn(a).(http.TLSConn); ok {
		t.Fatal("plaintext reported as TLS")
	}
	conn := watchH1StreamConn(h1TestTLSConn{a})
	defer conn.Close()
	tc, ok := conn.(http.TLSConn)
	if !ok || tc.NetConn() != a || tc.ConnectionState().ServerName != "unit.test" || tc.HandshakeContext(context.Background()) != errH1TestHandshake {
		t.Fatal("transport's TLS interface was not forwarded")
	}
}

// Keep the socket-close notification behind the response consumer, so the
// test exercises this ordering independently of how the goroutines are scheduled.
type h1TestGatedClose struct {
	*h1StreamConn
	gate <-chan struct{}
}

func (c *h1TestGatedClose) Close() error { <-c.gate; return c.h1StreamConn.Close() }

func TestH1StreamEarlyResponseStillEndsDownloadOnUploadLoss(t *testing.T) {
	testH1EarlyResponse(t, false)
}

func TestH1StreamClientCancelReleasesEarlyResponseWriter(t *testing.T) { testH1EarlyResponse(t, true) }

func testH1EarlyResponse(t *testing.T, cancelBeforeClose bool) {
	synctest.Test(t, func(t *testing.T) {
		a, peer := net.Pipe()
		defer a.Close()
		defer peer.Close()
		gate := make(chan struct{})
		openGate := sync.OnceFunc(func() { close(gate) })
		defer openGate()
		upload := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return &h1TestGatedClose{watchH1StreamConn(a).(*h1StreamConn), gate}, nil
		}}
		defer upload.CloseIdleConnections()
		body, downloadPeer := io.Pipe()
		defer downloadPeer.Close()
		requestWritten := make(chan struct{}, 1)
		rt := streamUpRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
			}
			trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { requestWritten <- struct{}{} }}
			return upload.RoundTrip(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
		})
		client, err := NewClient(&Config{Host: "unit.test", Mode: "stream-up"}, func() http.RoundTripper { return rt }, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		conn, err := client.Dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		read := make(chan error, 1)
		go func() { var b [1]byte; _, err := conn.Read(b[:]); read <- err }()
		response := make(chan error, 1)
		go func() {
			req, err := http.ReadRequest(bufio.NewReader(peer))
			if err == nil {
				var b [1]byte
				_, err = io.ReadFull(req.Body, b[:])
			}
			if err == nil {
				_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
			response <- err
		}()
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := <-response; err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // RoundTrip returned 200; no further request body is available.
		select {
		case err := <-read:
			t.Fatalf("download failed before its H1 upload socket closed: %v", err)
		default:
		}
		if cancelBeforeClose {
			client.Close() // No application Conn.Close: the transport still owns the pending body.
			synctest.Wait()
		}
		openGate()
		synctest.Wait()
		if cancelBeforeClose {
			select {
			case <-requestWritten:
			default:
				t.Fatal("client cancel detached the socket watch without releasing the active HTTP/1 writer")
			}
			return
		}
		select {
		case err := <-read:
			if err == nil {
				t.Fatal("download succeeded after losing upload")
			}
		default:
			t.Fatal("early 200 discarded the active upload watcher and left the GET blocked")
		}
	})
}

func TestH1StreamCompletedUploadsReuseOneSocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, peer := net.Pipe()
		defer a.Close()
		defer peer.Close()
		var dials atomic.Int32
		tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			if dials.Add(1) != 1 {
				return nil, errors.New("completed H1 socket was not reused")
			}
			return watchH1StreamConn(a), nil
		}}
		defer tr.CloseIdleConnections()
		server := make(chan error, 1)
		go func() {
			r := bufio.NewReader(peer)
			for range 2 {
				req, err := http.ReadRequest(r)
				if err == nil {
					var b []byte
					b, err = io.ReadAll(req.Body)
					if err == nil && string(b) != "x" {
						err = errors.New("incomplete upload")
					}
					req.Body.Close()
				}
				if err == nil {
					_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				}
				if err != nil {
					server <- err
					return
				}
			}
			server <- nil
		}()
		for range 2 {
			pr, pw := io.Pipe()
			req, err := http.NewRequest(http.MethodPost, "http://unit.test/upload", pr)
			if err != nil {
				t.Fatal(err)
			}
			req, finished := watchH1StreamUpload(req, pw)
			go func() { _, _ = pw.Write([]byte("x")); _ = pw.Close() }()
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if err := finished(); err != nil {
				t.Fatalf("completed H1 upload reported a false failure: %v", err)
			}
		}
		if err := <-server; err != nil {
			t.Fatal(err)
		}
		if n := dials.Load(); n != 1 {
			t.Fatalf("expected two requests on one socket, got %d dials", n)
		}
	})
}

func TestH1StreamUnmarkedTransportCanContinueUploading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		req, err := http.NewRequest(http.MethodPost, "http://unit.test/upload", pr)
		if err != nil {
			t.Fatal(err)
		}
		req, finish := watchH1StreamUpload(req, pw)
		// Multiplexed transports do not attach the H1 lifetime to their socket.
		httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: a})
		if err := finish(); err != nil {
			t.Fatal(err)
		} // Early successful HTTP/2 or HTTP/3 response.
		go func() { _, _ = pw.Write([]byte("x")) }()
		var next [1]byte
		if _, err := io.ReadFull(pr, next[:]); err != nil || next[0] != 'x' {
			t.Fatalf("upload changed after early response: %q, %v", next, err)
		}
	})
}
