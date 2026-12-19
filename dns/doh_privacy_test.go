package dns

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/metacubex/http"
	D "github.com/miekg/dns"
)

type privacyTransport func(*http.Request) (*http.Response, error)

func (r privacyTransport) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }

func TestDoHDiagnosticPrivacy(t *testing.T) {
	const upstream = "https://fixture:private-pass@resolver.invalid:8443/private-path?id=private-query#private-fragment"
	doh := newDoHClient(upstream, nil, false, nil, nil, "").(*dnsOverHTTPS)
	defer doh.Close()
	if doh.Address() != "https://resolver.invalid:8443" {
		t.Fatal("unexpected DoH display address")
	}
	query := new(D.Msg).SetQuestion("example.invalid.", D.TypeA)
	for _, code := range []int{0, 403, 200} {
		client := &http.Client{Transport: privacyTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/private-path" || r.URL.Query().Get("dns") == "" || r.URL.User.Username() != "fixture" {
				t.Fatal("display redaction changed real request")
			}
			if code == 0 {
				return nil, context.DeadlineExceeded
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("private-reply"))}, nil
		})}
		_, err := doh.exchangeHTTPS(context.Background(), client, query)
		if err == nil || !strings.Contains(err.Error(), doh.Address()) || strings.Contains(err.Error(), "private-") ||
			strings.Contains(err.Error(), "fixture") || strings.Contains(err.Error(), "dns=") {
			t.Fatalf("unexpected diagnostic for status %d: %v", code, err)
		}
		if code == 0 {
			var nested *url.Error
			if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &nested) || !doh.shouldRetry(err) {
				t.Fatal("timeout lost its cause or retry behavior")
			}
		}
		if code == 403 && !strings.Contains(err.Error(), "403") {
			t.Fatal("missing HTTP status")
		}
		if doh.url.String() != upstream {
			t.Fatal("upstream URL mutated")
		}
	}
}
