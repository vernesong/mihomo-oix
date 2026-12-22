package constant

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestSmartBlockIsSharedWithDialCopies(t *testing.T) {
	metadata := &Metadata{
		NetWork: TCP, Host: "example.com", DstIP: netip.MustParseAddr("198.51.100.1"), DstPort: 443,
		DNSMode: DNSMapping,
	}
	if got := metadata.SmartBlock.String(); got != "" {
		t.Fatalf("untracked connection reports %q", got)
	}
	metadata.SmartBlock.Block() // nothing to record
	if metadata.SmartBlock.Blocked() {
		t.Fatal("an untracked connection was blocked")
	}

	metadata.SmartBlock.Track()
	dial := metadata.Pure()
	if dial == metadata {
		t.Fatal("setup: Pure did not copy the metadata")
	}
	metadata.SmartBlock.Block() // DELETE /connections/smart/{id} writes the tracked metadata
	if !dial.SmartBlock.Blocked() {
		t.Fatal("the Smart group's copy does not see the block")
	}
	dial.SmartBlock.Degrade()
	if !metadata.SmartBlock.Blocked() {
		t.Fatalf("a group close replaced the user's block: %q", metadata.SmartBlock)
	}

	data, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"smartBlock":"blocked"`) {
		t.Fatalf("JSON = %s", data)
	}
}

func TestSmartBlockDegrade(t *testing.T) {
	var b SmartBlock
	b.Track()
	if b.String() != "normal" || b.Degraded() || b.Blocked() {
		t.Fatalf("tracked state = %q", b)
	}
	b.Degrade()
	if !b.Degraded() || b.String() != "degraded" {
		t.Fatalf("state after Degrade = %q", b)
	}
	b.Track() // a new rule walk starts over
	if b.String() != "normal" {
		t.Fatalf("state after Track = %q", b)
	}
}
