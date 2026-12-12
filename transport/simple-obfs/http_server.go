package obfs

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/randv2"
)

type HTTPObfsServer struct {
	net.Conn
	bio           *bufio.Reader
	body          io.ReadCloser // the payload of the upgrade request, read before the stream
	firstRequest  bool
	firstResponse bool
}

func (hos *HTTPObfsServer) Upstream() any {
	return hos.Conn
}

// Read streams the body of the upgrade request and then the connection. The body comes
// from a peer that has not authenticated yet, so it is never buffered whole: its declared
// length is the peer's to choose.
func (hos *HTTPObfsServer) Read(b []byte) (int, error) {
	if hos.firstRequest {
		bio := bufio.NewReader(hos.Conn)
		req, err := http.ReadRequest(bio)
		if err != nil {
			return 0, err
		}
		if req.Method != "GET" || req.Header.Get("Connection") != "Upgrade" {
			return 0, io.EOF
		}
		hos.bio = bio
		hos.body = req.Body
		hos.firstRequest = false
	}

	if hos.body != nil {
		n, err := hos.body.Read(b)
		if err != io.EOF {
			return n, err
		}
		_ = hos.body.Close()
		hos.body = nil
		if n > 0 {
			return n, nil
		}
	}

	return hos.bio.Read(b)
}

const httpResponseTemplate = "HTTP/1.1 101 Switching Protocols\r\n" +
	"Server: nginx/1.%d.%d\r\n" +
	"Date: %s\r\n" +
	"Upgrade: websocket\r\n" +
	"Connection: Upgrade\r\n" +
	"Sec-WebSocket-Accept: %s\r\n" +
	"\r\n"

var (
	vMajor = randv2.IntN(11)
	vMinor = randv2.IntN(12)
)

func (hos *HTTPObfsServer) Write(b []byte) (int, error) {
	if hos.firstResponse {
		randBytes := make([]byte, 16)
		rand.Read(randBytes)
		date := time.Now().Format(time.RFC1123)
		resp := fmt.Sprintf(httpResponseTemplate, vMajor, vMinor, date, base64.URLEncoding.EncodeToString(randBytes))
		_, err := hos.Conn.Write([]byte(resp))
		if err != nil {
			return 0, err
		}
		hos.firstResponse = false
	}
	return hos.Conn.Write(b)
}

func NewHTTPObfsServer(conn net.Conn) net.Conn {
	return &HTTPObfsServer{
		Conn:          conn,
		firstRequest:  true,
		firstResponse: true,
	}
}
