package config

import (
	"strings"
	"testing"
)

func TestInvalidNameServerDoesNotEchoURL(t *testing.T) {
	_, err := parseNameServer([]string{"https://resolver.invalid/private%zz"}, false, false)
	if err == nil || !strings.Contains(err.Error(), "NameServer[0]") ||
		strings.Contains(err.Error(), "resolver.invalid") || strings.Contains(err.Error(), "private") {
		t.Fatalf("unexpected nameserver error: %v", err)
	}
}
