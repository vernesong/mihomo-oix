package obfs

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestHTTPObfsRoundTrip(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	client := NewHTTPObfs(clientRaw, "example.com", "80")
	server := NewHTTPObfsServer(serverRaw)

	go func() {
		_, _ = client.Write([]byte("first payload"))
		_, _ = client.Write([]byte(" and the stream"))
	}()
	want := "first payload and the stream"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(server, got); err != nil || string(got) != want {
		t.Fatalf("server read %q, %v", got, err)
	}

	go func() { _, _ = server.Write([]byte("reply")) }()
	reply := make([]byte, len("reply"))
	if _, err := io.ReadFull(client, reply); err != nil || string(reply) != "reply" {
		t.Fatalf("client read %q, %v", reply, err)
	}
}

// The body of the upgrade request comes from a peer that has not authenticated yet: it is
// handed on as it arrives, never collected up to the length the peer declared.
func TestHTTPObfsServerStreamsRequestBody(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	server := NewHTTPObfsServer(serverRaw)

	go func() {
		_, _ = clientRaw.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nContent-Length: 1099511627776\r\n\r\n"))
		_, _ = clientRaw.Write([]byte("first bytes"))
		// then nothing: a buffering server would wait for the declared terabyte
	}()

	read := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := server.Read(buf)
		read <- string(buf[:n])
	}()
	select {
	case got := <-read:
		if got != "first bytes" {
			t.Fatalf("server read %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the server waits for the whole declared body before returning any of it")
	}
}
