package constant

import (
	"encoding/json"
	"sync/atomic"
)

const (
	smartBlockNormal uint32 = iota + 1
	smartBlockBlocked
	smartBlockDegraded
)

// SmartBlock tells a Smart group why one of its connections ended: "blocked" when the user
// closed it through the API, "degraded" when the group closed it on purpose, else
// "normal". The API and the group's closers set it while the connection and GET
// /connections read it, and the copies of the metadata made for dialing (Pure) are the
// ones the group sees, so the state sits behind a pointer the copies share.
type SmartBlock struct {
	state *atomic.Uint32
}

// Track starts tracking a connection routed through a Smart group, as "normal". It runs
// while the connection is matched against the rules, before the metadata is copied or
// shared with another goroutine.
func (b *SmartBlock) Track() {
	if b.state == nil {
		b.state = new(atomic.Uint32)
	}
	b.state.Store(smartBlockNormal)
}

// Block records that the user closed the connection. A connection no Smart group tracks
// has nothing to record.
func (b SmartBlock) Block() {
	if b.state != nil {
		b.state.Store(smartBlockBlocked)
	}
}

// Degrade records that the group closed the connection on purpose; a block by the user
// stays.
func (b SmartBlock) Degrade() {
	if b.state != nil {
		b.state.CompareAndSwap(smartBlockNormal, smartBlockDegraded)
	}
}

func (b SmartBlock) Blocked() bool  { return b.load() == smartBlockBlocked }
func (b SmartBlock) Degraded() bool { return b.load() == smartBlockDegraded }

func (b SmartBlock) load() uint32 {
	if b.state == nil {
		return 0
	}
	return b.state.Load()
}

func (b SmartBlock) String() string {
	switch b.load() {
	case smartBlockNormal:
		return "normal"
	case smartBlockBlocked:
		return "blocked"
	case smartBlockDegraded:
		return "degraded"
	default:
		return ""
	}
}

func (b SmartBlock) MarshalJSON() ([]byte, error) {
	return json.Marshal(b.String())
}
