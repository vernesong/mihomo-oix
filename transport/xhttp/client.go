package xhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/httputils"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

// ConnIdleTimeout defines the maximum time an idle TCP session can survive in the tunnel,
// so it should be consistent across HTTP versions and with other transports.
const ConnIdleTimeout = 300 * time.Second

// QuicgoH3KeepAlivePeriod consistent with quic-go
const QuicgoH3KeepAlivePeriod = 10 * time.Second

// ChromeH2KeepAlivePeriod consistent with chrome
const ChromeH2KeepAlivePeriod = 45 * time.Second

type (
	DialRawFunc  func(ctx context.Context) (net.Conn, error)
	WrapTLSFunc  func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error)
	DialQUICFunc func(ctx context.Context, cfg *quic.Config) (*quic.Conn, error)
)

type TransportMaker func() http.RoundTripper

type PacketUpWriter struct {
	ctx                  context.Context
	cancel               context.CancelCauseFunc
	cfg                  *Config
	scMaxEachPostBytes   int
	scMinPostsIntervalMs Range
	sessionID            string
	transport            http.RoundTripper
	writeMu              sync.Mutex
	writeCond            sync.Cond
	seq                  uint64
	buf                  []byte
	timer                *time.Timer
}

func (c *PacketUpWriter) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := context.Cause(c.ctx); err != nil {
		return 0, err
	}

	data := bytes.NewBuffer(b)
	for data.Len() > 0 {
		if c.timer == nil { // start a timer to flush the buffer
			c.timer = time.AfterFunc(time.Duration(c.scMinPostsIntervalMs.Rand())*time.Millisecond, c.flush)
		}

		c.buf = append(c.buf, data.Next(c.scMaxEachPostBytes-len(c.buf))...) // let buffer fill up to scMaxEachPostBytes

		if len(c.buf) >= c.scMaxEachPostBytes { // too much data in buffer, wait the flush complete
			c.writeCond.Wait()
			if err := context.Cause(c.ctx); err != nil {
				return 0, err
			}
		}
	}
	return len(b), nil
}

func (c *PacketUpWriter) flush() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	defer c.writeCond.Broadcast() // wake up the waited Write() call

	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}

	if c.ctx.Err() != nil || len(c.buf) == 0 {
		return
	}
	// A transport may still own the request body after returning its response.
	batch := c.buf
	c.buf = nil
	if _, err := c.write(batch); err != nil {
		c.cancel(err)
	}
}

func (c *PacketUpWriter) write(b []byte) (int, error) {
	u := url.URL{
		Scheme: "https",
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}

	req, err := http.NewRequestWithContext(c.ctx, c.cfg.GetNormalizedUplinkHTTPMethod(), u.String(), nil)
	if err != nil {
		return 0, err
	}

	seqStr := strconv.FormatUint(c.seq, 10)
	c.seq++

	if err := c.cfg.FillPacketRequest(req, c.sessionID, seqStr, b); err != nil {
		return 0, err
	}
	req.Host = c.cfg.Host

	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("xhttp packet-up bad status: %s", resp.Status)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, err
	}

	return len(b), nil
}

func (c *PacketUpWriter) Close() error {
	ch := make(chan struct{})
	go func() { // flush in the background
		defer close(ch)
		c.flush()
	}()
	select {
	case <-ch:
	case <-time.After(time.Second):
	}
	c.cancel(net.ErrClosed)
	httputils.CloseTransport(c.transport)
	return nil
}

func NewTransport(dialRaw DialRawFunc, wrapTLS WrapTLSFunc, dialQUIC DialQUICFunc, alpn []string, keepAlivePeriod time.Duration, h2MaxReceiveBufferPerStream int) http.RoundTripper {
	if len(alpn) == 1 && alpn[0] == "h3" { // `alpn: [h3]` means using h3 mode
		if keepAlivePeriod == 0 {
			keepAlivePeriod = QuicgoH3KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		return &http3.Transport{
			QUICConfig: &quic.Config{
				MaxIncomingStreams: -1, // don't allow the server to create bidirectional streams
				KeepAlivePeriod:    keepAlivePeriod,
				MaxIdleTimeout:     ConnIdleTimeout,
			},
			Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return dialQUIC(ctx, cfg)
			},
		}
	}
	if len(alpn) == 1 && alpn[0] == "http/1.1" { // `alpn: [http/1.1]` means using http/1.1 mode
		dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialRaw(ctx)
			if err != nil {
				return nil, err
			}
			wrapped, err := wrapTLS(ctx, raw, false)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return watchH1StreamConn(wrapped), nil
		}
		return &http.Transport{
			DialContext:       dialContext,
			DialTLSContext:    dialContext,
			IdleConnTimeout:   ConnIdleTimeout,
			ForceAttemptHTTP2: false, // only http/1.1
		}
	}
	if keepAlivePeriod == 0 {
		keepAlivePeriod = ChromeH2KeepAlivePeriod
	}
	if keepAlivePeriod < 0 {
		keepAlivePeriod = 0
	}
	// use h2c mode to disallow the net/http fallback to http1.1
	//
	// Note that this usage is only applicable to our own net/http fork.
	// The standard library also needs to mask the tls.Conn type for the conn returned by DialTLSContext,
	// see: https://github.com/golang/go/issues/79293#issuecomment-4426393534
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialRaw(ctx)
			if err != nil {
				return nil, err
			}
			wrapped, err := wrapTLS(ctx, raw, true)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return wrapped, nil
		},
		IdleConnTimeout: ConnIdleTimeout,
		Protocols:       protocols,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream: h2MaxReceiveBufferPerStream,
			SendPingTimeout:           keepAlivePeriod,
		},
	}
}

type Client struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	mode                  string
	cfg                   *Config
	scMaxEachPostBytes    Range
	scMinPostsIntervalMs  Range
	generateSessionID     func() string
	makeTransport         TransportMaker
	makeDownloadTransport TransportMaker
	uploadManager         *ReuseManager
	downloadManager       *ReuseManager
}

func NewClient(cfg *Config, makeTransport TransportMaker, makeDownloadTransport TransportMaker, hasReality bool) (*Client, error) {
	mode := cfg.EffectiveMode(hasReality)
	switch mode {
	case "stream-one", "stream-up", "packet-up":
	default:
		return nil, fmt.Errorf("xhttp mode %s is not implemented yet", mode)
	}
	scMaxEachPostBytes, err := cfg.GetNormalizedScMaxEachPostBytes()
	if err != nil {
		return nil, err
	}
	scMinPostsIntervalMs, err := cfg.GetNormalizedScMinPostsIntervalMs()
	if err != nil {
		return nil, err
	}
	generateSessionID, err := cfg.GetGenerateSessionID()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())

	client := &Client{
		mode:                  mode,
		cfg:                   cfg,
		scMaxEachPostBytes:    scMaxEachPostBytes,
		scMinPostsIntervalMs:  scMinPostsIntervalMs,
		generateSessionID:     generateSessionID,
		makeTransport:         makeTransport,
		makeDownloadTransport: makeDownloadTransport,
		ctx:                   ctx,
		cancel:                cancel,
	}
	if cfg.ReuseConfig != nil {
		client.uploadManager, err = NewReuseManager(cfg.ReuseConfig, makeTransport)
		if err != nil {
			return nil, err
		}
		client.makeTransport = client.uploadManager.GetTransport
		if cfg.DownloadConfig != nil {
			if makeDownloadTransport == nil {
				return nil, fmt.Errorf("xhttp: download manager requires download transport maker")
			}
			client.downloadManager, err = NewReuseManager(cfg.DownloadConfig.ReuseConfig, makeDownloadTransport)
			if err != nil {
				return nil, err
			}
			client.makeDownloadTransport = client.downloadManager.GetTransport
		}
	}
	return client, nil
}

func (c *Client) Close() error {
	c.cancel()
	var errs []error
	if c.uploadManager != nil {
		err := c.uploadManager.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}
	if c.downloadManager != nil {
		err := c.downloadManager.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Client) Dial(ctx context.Context) (net.Conn, error) {
	switch c.mode {
	case "stream-one":
		return c.DialStreamOne(ctx)
	case "stream-up":
		return c.DialStreamUp(ctx)
	case "packet-up":
		return c.DialPacketUp(ctx)
	default:
		return nil, fmt.Errorf("xhttp mode %s is not implemented yet", c.mode)
	}
}

// onlyRoundTripper is a wrapper that prevents the underlying transport from being closed.
type onlyRoundTripper struct {
	http.RoundTripper
}

func (c *Client) getTransport() (uploadTransport http.RoundTripper, downloadTransport http.RoundTripper, err error) {
	uploadTransport = c.makeTransport()
	downloadTransport = onlyRoundTripper{uploadTransport}
	if c.makeDownloadTransport != nil {
		downloadTransport = c.makeDownloadTransport()
	}
	return
}

func (c *Client) DialStreamOne(ctx context.Context) (net.Conn, error) {
	transport, _, err := c.getTransport()
	if err != nil {
		return nil, err
	}

	requestURL := url.URL{
		Scheme: "https",
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}
	pr, pw := io.Pipe()

	conn := &Conn{writer: pw}

	// Use gotConn to detect when TCP connection is established, so we can
	// return the conn immediately without waiting for the HTTP response.
	// This breaks the deadlock where CDN buffers response headers until the
	// server sends body data, but the server waits for our request body,
	// which can't be sent because we haven't returned the conn yet.
	gotConn := make(chan bool, 1)

	reqCtx, reqCancel := context.WithCancel(c.ctx) // reqCtx must alive during conn not closed
	stop := context.AfterFunc(ctx, reqCancel)      // temporarily connect ctx with reqCtx when dialing
	defer stop()                                   // disconnect ctx with reqCtx after dialing

	addrCtx := httputils.NewAddrContext(&conn.NetAddr, reqCtx)
	streamCtx := httptrace.WithClientTrace(addrCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			select {
			case gotConn <- true:
			default: // GotConn maybe called multiple times, ignore the second and later calls
			}
		},
	})

	req, err := http.NewRequestWithContext(streamCtx, c.cfg.GetNormalizedUplinkHTTPMethod(), requestURL.String(), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(transport)
		reqCancel()
		return nil, err
	}
	req.Host = c.cfg.Host

	if err = c.cfg.FillStreamRequest(req, ""); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(transport)
		reqCancel()
		return nil, err
	}

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := transport.RoundTrip(req)
		if err != nil {
			wrc.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			wrc.CloseWithError(fmt.Errorf("xhttp stream-one bad status: %s", resp.Status))
			return
		}
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		// RoundTrip failed before TCP connected (e.g. DNS failure)
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(transport)
		reqCancel()
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		return nil, err
	}

	conn.reader = wrc
	conn.onClose = func() {
		_ = pr.Close()
		httputils.CloseTransport(transport)
		reqCancel()
	}

	return conn, nil
}

func (c *Client) DialStreamUp(ctx context.Context) (net.Conn, error) {
	uploadTransport, downloadTransport, err := c.getTransport()
	if err != nil {
		return nil, err
	}

	downloadCfg := c.cfg
	if ds := c.cfg.DownloadConfig; ds != nil {
		downloadCfg = ds
	}

	streamURL := url.URL{
		Scheme: "https",
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}

	downloadURL := url.URL{
		Scheme: "https",
		Host:   downloadCfg.Host,
		Path:   downloadCfg.NormalizedPath(),
	}
	pr, pw := io.Pipe()

	conn := &Conn{writer: pw}

	sessionID := c.generateSessionID()

	reqCtx, reqCancel := context.WithCancelCause(c.ctx)
	stop := context.AfterFunc(ctx, func() { reqCancel(context.Cause(ctx)) })
	defer stop() // After Dial returns, the caller owns the lifetime.
	release := sync.OnceFunc(func() {
		reqCancel(net.ErrClosed)
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
	})

	downloadReq, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodGet,
		downloadURL.String(),
		nil,
	)
	if err != nil {
		release()
		return nil, err
	}

	if err := downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		release()
		return nil, err
	}
	downloadReq.Host = downloadCfg.Host

	uploadReq, err := http.NewRequestWithContext(
		reqCtx,
		c.cfg.GetNormalizedUplinkHTTPMethod(),
		streamURL.String(),
		pr,
	)
	if err != nil {
		release()
		return nil, err
	}

	if err = c.cfg.FillStreamRequest(uploadReq, sessionID); err != nil {
		release()
		return nil, err
	}
	uploadReq.Host = c.cfg.Host

	reader := splitUpReader{NewWaitReadCloser(), reqCtx}
	// A split stream has one lifetime. A failed upload cannot leave the peer
	// waiting for more bytes while the application is blocked on the download.
	abort := func(err error) {
		reqCancel(err)
		cause := context.Cause(reqCtx)
		_ = pr.CloseWithError(cause)
		reader.CloseWithError(cause)
	}

	if err := reader.open(downloadReq, downloadTransport, &conn.NetAddr, "stream-up", abort); err != nil {
		release()
		return nil, err
	}

	// Start upload after download TCP is connected, so the server has likely
	// already processed the GET and created the session. This preserves the
	// original ordering (download before upload) while still being async.
	go func() {
		req, finishUpload := watchH1StreamUpload(uploadReq, pw)
		defer func() {
			if err := finishUpload(); err != nil {
				abort(err)
			}
		}()
		resp, err := uploadTransport.RoundTrip(req)
		if err != nil {
			abort(err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			abort(fmt.Errorf("xhttp stream-up upload bad status: %s", resp.Status))
			return
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			abort(err)
		}
	}()

	conn.reader = reader
	conn.onClose = func() {
		_ = pr.Close()
		release()
	}

	return conn, nil
}

// Preserve the terminal error from the other half, not the incidental error
// from closing the local response body to interrupt its blocked Read.
type splitUpReader struct {
	*WaitReadCloser
	ctx context.Context
}

func (r splitUpReader) Read(p []byte) (int, error) {
	n, err := r.WaitReadCloser.Read(p)
	if err != nil {
		if cause := context.Cause(r.ctx); cause != nil {
			return n, cause
		}
	}
	return n, err
}

// Establish the download before sending an upload, without waiting for a proxy
// that buffers response headers. Only the first selected carrier publishes its address.
func (r splitUpReader) open(req *http.Request, transport http.RoundTripper, addr *httputils.NetAddr, mode string, abort func(error)) error {
	dialResult := make(chan error, 1)
	var dialOnce sync.Once
	reportDial := func(carrier net.Conn, err error) {
		dialOnce.Do(func() {
			if carrier != nil {
				httputils.SetAddrFromConn(addr, carrier)
			}
			dialResult <- err
		})
	}

	downloadCtx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			reportDial(info.Conn, nil)
		},
	})

	go func() {
		resp, err := transport.RoundTrip(req.WithContext(downloadCtx))
		if err != nil {
			reportDial(nil, err)
			abort(err)
			return
		}
		if resp.StatusCode != http.StatusOK {
			err := fmt.Errorf("xhttp %s download bad status: %s", mode, resp.Status)
			reportDial(nil, err)
			abort(err)
			_ = resp.Body.Close()
			return
		}
		r.Set(resp.Body)
		reportDial(nil, nil) // A successful response also suffices on transports without GotConn.
	}()

	return <-dialResult
}

func (c *Client) DialPacketUp(ctx context.Context) (net.Conn, error) {
	uploadTransport, downloadTransport, err := c.getTransport()
	if err != nil {
		return nil, err
	}

	downloadCfg := c.cfg
	if ds := c.cfg.DownloadConfig; ds != nil {
		downloadCfg = ds
	}
	sessionID := c.generateSessionID()

	downloadURL := url.URL{
		Scheme: "https",
		Host:   downloadCfg.Host,
		Path:   downloadCfg.NormalizedPath(),
	}

	reqCtx, reqCancel := context.WithCancelCause(c.ctx)
	stop := context.AfterFunc(ctx, func() { reqCancel(context.Cause(ctx)) })
	defer stop()
	reader := splitUpReader{NewWaitReadCloser(), reqCtx}
	// A packet write can return before its POST is flushed. A terminal POST
	// error must also reach a caller that only reads from here on.
	context.AfterFunc(reqCtx, func() { reader.CloseWithError(context.Cause(reqCtx)) })
	release := func() {
		reqCancel(net.ErrClosed)
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
	}
	writer := &PacketUpWriter{
		ctx:                  reqCtx,
		cancel:               reqCancel,
		cfg:                  c.cfg,
		scMaxEachPostBytes:   c.scMaxEachPostBytes.Rand(),
		scMinPostsIntervalMs: c.scMinPostsIntervalMs,
		sessionID:            sessionID,
		transport:            uploadTransport,
		seq:                  0,
	}
	writer.writeCond = sync.Cond{L: &writer.writeMu}
	conn := &Conn{writer: writer}

	downloadReq, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodGet,
		downloadURL.String(),
		nil,
	)
	if err != nil {
		release()
		return nil, err
	}
	if err = downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		release()
		return nil, err
	}
	downloadReq.Host = downloadCfg.Host

	if err := reader.open(downloadReq, downloadTransport, &conn.NetAddr, "packet-up", reqCancel); err != nil {
		release()
		return nil, err
	}
	conn.reader = reader
	conn.onClose = func() {
		// The writer already flushed and released the upload transport.
		httputils.CloseTransport(downloadTransport)
	}

	return conn, nil
}

// WaitReadCloser is an io.ReadCloser that blocks on Read() until the underlying
// ReadCloser is provided via Set(). This enables returning a reader immediately
// while the actual HTTP response body is obtained asynchronously in a goroutine,
// breaking the synchronous RoundTrip deadlock with CDN header buffering.
type WaitReadCloser struct {
	wait      chan struct{}
	once      sync.Once
	closeOnce sync.Once
	closeErr  error
	rc        io.ReadCloser
	err       error
}

func NewWaitReadCloser() *WaitReadCloser {
	return &WaitReadCloser{wait: make(chan struct{})}
}

// Set provides the underlying ReadCloser and unblocks any pending Read calls.
// Must be called at most once. If Close was already called, rc is closed to
// prevent leaks.
func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.setup(rc, nil)
}

// CloseWithError records an error and unblocks any pending Read calls.
func (w *WaitReadCloser) CloseWithError(err error) {
	_ = w.closeWithError(err)
}

// setup sets the underlying ReadCloser and error.
func (w *WaitReadCloser) setup(rc io.ReadCloser, err error) {
	w.once.Do(func() {
		w.rc = rc
		w.err = err
		close(w.wait)
	})
	if w.err != nil && rc != nil {
		_ = rc.Close()
	}
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	<-w.wait
	if w.rc == nil {
		return 0, w.err
	}
	return w.rc.Read(b)
}

func (w *WaitReadCloser) Close() error {
	return w.closeWithError(net.ErrClosed)
}

func (w *WaitReadCloser) closeWithError(err error) error {
	w.setup(nil, err)
	w.closeOnce.Do(func() {
		if w.rc != nil {
			w.closeErr = w.rc.Close()
		}
	})
	return w.closeErr
}
