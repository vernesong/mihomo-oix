package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
)

type streamUpRoundTrip func(*http.Request) (*http.Response, error)

func (fn streamUpRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

type streamUpReadingBody struct {
	io.ReadCloser
	reading chan struct{}
}

func (b *streamUpReadingBody) Read(p []byte) (int, error) {
	close(b.reading)
	return b.ReadCloser.Read(p)
}

// Losing the upload must wake an application reading the other half of the stream,
// whether or not the download response headers have arrived.
func TestSplitUploadFailureEndsDownload(t *testing.T) {
	for _, mode := range []string{"stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) { testSplitUploadFailure(t, mode) })
	}
}

func testSplitUploadFailure(t *testing.T, mode string) {
	for _, headers := range []bool{false, true} {
		name := "before-headers"
		if headers {
			name = "after-headers"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				body, peer := io.Pipe()
				defer peer.Close()
				read := make(chan struct{})
				failUpload := make(chan struct{})
				posted := make(chan struct{})
				uploadErr := errors.New("upload connection lost")
				transport := streamUpRoundTrip(func(r *http.Request) (*http.Response, error) {
					if r.Method == http.MethodGet {
						httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{Conn: a})
						if !headers {
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						return &http.Response{StatusCode: http.StatusOK, Body: &streamUpReadingBody{body, read}}, nil
					}
					close(posted)
					<-failUpload
					defer r.Body.Close()
					return nil, uploadErr
				})
				client, err := NewClient(&Config{Host: "example.invalid", Mode: mode}, func() http.RoundTripper { return transport }, nil, false)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				conn, err := client.Dial(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				result := make(chan error, 1)
				go func() { var p [1]byte; _, err := conn.Read(p[:]); result <- err }()
				if headers {
					<-read
				}
				if mode == "packet-up" {
					if _, err := conn.Write([]byte("x")); err != nil {
						t.Fatal(err)
					}
				}
				<-posted
				close(failUpload)
				synctest.Wait()
				select {
				case err := <-result:
					if !errors.Is(err, uploadErr) {
						t.Fatalf("download lost upload failure: %v", err)
					}
				default:
					t.Fatal("upload failure did not release download")
				}
			})
		})
	}
}

// A completed GET establishes the stream even for a transport without a GotConn hook.
func TestStreamUpDownloadResponseWithoutTrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		body, peer := io.Pipe()
		defer peer.Close()
		rt := streamUpRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
			}
			<-r.Context().Done()
			_ = r.Body.Close()
			return nil, r.Context().Err()
		})
		client, err := NewClient(&Config{Host: "example.invalid", Mode: "stream-up"}, func() http.RoundTripper { return rt }, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		dial := make(chan error, 1)
		go func() {
			conn, err := client.Dial(ctx)
			if conn != nil {
				_ = conn.Close()
			}
			dial <- err
		}()
		synctest.Wait()
		select {
		case err := <-dial:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Error("successful GET did not complete dial")
		}
	})
}

type streamUpAddress struct {
	net.Conn
	addr net.Addr
}

func (s streamUpAddress) RemoteAddr() net.Addr { return s.addr }

// An HTTP transport can call GotConn more than once for a retried GET.
// The net.Conn already handed to the application must expose a stable address.
func TestStreamUpDialAddressIsFirstConnection(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	first := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 81}
	second := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 82}
	retry, retried := make(chan struct{}), make(chan struct{})
	rt := streamUpRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			got := httptrace.ContextClientTrace(r.Context()).GotConn
			got(httptrace.GotConnInfo{Conn: streamUpAddress{a, first}})
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-retry:
			}
			got(httptrace.GotConnInfo{Conn: streamUpAddress{a, second}})
			close(retried)
		}
		<-r.Context().Done()
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, r.Context().Err()
	})
	client, err := NewClient(&Config{Host: "example.invalid", Mode: "stream-up"}, func() http.RoundTripper { return rt }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := client.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	close(retry)
	<-retried
	if c.RemoteAddr() != first {
		t.Fatal("a retry changed the address of a connection already returned by Dial")
	}
}

// RoundTrip may finish its response while its transport still owns the request
// body. Closing the stream must flush the tail without changing either batch.
func TestPacketUpEarlyResponseKeepsEachRequestBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		download, peer := io.Pipe()
		defer peer.Close()
		bodies := make(chan io.ReadCloser, 3)
		rt := streamUpRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return &http.Response{StatusCode: http.StatusOK, Body: download}, nil
			}
			if err := r.Context().Err(); err != nil {
				t.Errorf("tail already canceled: %v", err)
				return nil, err
			}
			bodies <- r.Body
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		client, err := NewClient(&Config{Host: "example.invalid", Mode: "packet-up", ScMinPostsIntervalMs: "30000"}, func() http.RoundTripper { return rt }, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		conn, err := client.Dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("first")); err != nil {
			t.Fatal(err)
		}
		first := <-bodies
		if _, err := conn.Write([]byte("final")); err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if len(bodies) != 1 {
			t.Fatalf("close submitted %d pending batches, want 1", len(bodies))
		}
		for _, part := range []struct {
			r    io.ReadCloser
			want string
		}{{first, "first"}, {<-bodies, "final"}} {
			got, err := io.ReadAll(part.r)
			part.r.Close()
			if err != nil || string(got) != part.want {
				t.Fatalf("request body after early reply = %q, want %q (err %v)", got, part.want, err)
			}
		}
	})
}
