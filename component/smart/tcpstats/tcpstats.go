package tcpstats

import (
	"sync"
	"time"

	list "github.com/bahlo/generic-list-go"
)

// The sampler holds increments until the window clears this floor.
const (
	lossWindowMinSegs   = 64
	lossWindowMinBytes  = 64 << 10
	lossSamplerCapacity = 4096
)

// The interval is a variable so a test can shrink it instead of waiting it out.
var lossSamplerTTL = 30 * time.Minute

type Stats struct {
	BytesSent    uint64
	BytesRetrans uint64
	SegsOut      uint64
	RetransSegs  uint64
}

type lossSamplerEntry struct {
	source       uint64
	segs         uint64 // counters at the last judged window
	retransSegs  uint64
	bytesSent    uint64
	bytesRetrans uint64
	updated      time.Time // the last read, so an idle socket expires
}

// LossSampler judges one socket's counters in windows: increments below the window floor
// are held and accumulate, and a judged window is consumed exactly once. When full it
// forgets the socket read longest ago: a socket shared by many streams is read whenever
// one of them closes, and forgetting it would judge its whole lifetime again.
type LossSampler struct {
	mu      sync.Mutex
	entries map[uint64]*list.Element[lossSamplerEntry]
	order   *list.List[lossSamplerEntry] // least recently read first
}

func NewLossSampler() *LossSampler {
	return &LossSampler{entries: make(map[uint64]*list.Element[lossSamplerEntry]), order: list.New[lossSamplerEntry]()}
}

func (s *Stats) LossRate() float64 {
	if s == nil {
		return 0
	}
	var rate float64
	if s.SegsOut > 0 {
		rate = float64(s.RetransSegs) / float64(s.SegsOut)
	} else if s.BytesSent > 0 {
		rate = float64(s.BytesRetrans) / float64(s.BytesSent)
	} else {
		return 0
	}
	if rate > 1 {
		return 1
	}
	return rate
}

func (s *Stats) TotalSent() uint64 {
	if s == nil {
		return 0
	}
	if s.SegsOut > 0 {
		return s.SegsOut
	}
	return s.BytesSent
}

func (s *Stats) TotalRetrans() uint64 {
	if s == nil {
		return 0
	}
	if s.RetransSegs > 0 || s.SegsOut > 0 {
		return s.RetransSegs
	}
	return s.BytesRetrans
}

func (s *Stats) meetsLossWindowFloor() bool {
	if s == nil {
		return false
	}
	if s.SegsOut > 0 {
		return s.SegsOut >= lossWindowMinSegs
	}
	return s.BytesSent >= lossWindowMinBytes
}

// Consume returns the judged window this read completes: the counters accumulated since
// the last judged window, or nil while they are still below the floor or unchanged.
func (s *LossSampler) Consume(source uint64, stats *Stats) *Stats {
	if stats == nil {
		return nil
	}
	if s == nil || source == 0 {
		// no identity to accumulate on, judge the read itself once it clears the floor
		if stats.meetsLossWindowFloor() {
			return stats
		}
		return nil
	}

	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	var entry lossSamplerEntry
	elem, known := s.entries[source]
	if known {
		entry = elem.Value
	}
	if known && (stats.SegsOut < entry.segs ||
		stats.RetransSegs < entry.retransSegs ||
		stats.BytesSent < entry.bytesSent ||
		stats.BytesRetrans < entry.bytesRetrans) {
		known = false // counters going backwards mean the pointer now holds a fresh socket
	}
	if known && now.Sub(entry.updated) > lossSamplerTTL {
		known = false // a long gap rereads the lifetime counters of a possibly new socket
	}
	if !known {
		entry = lossSamplerEntry{source: source}
	}
	entry.updated = now

	window := Stats{
		SegsOut:      stats.SegsOut - entry.segs,
		RetransSegs:  stats.RetransSegs - entry.retransSegs,
		BytesSent:    stats.BytesSent - entry.bytesSent,
		BytesRetrans: stats.BytesRetrans - entry.bytesRetrans,
	}
	judged := window.meetsLossWindowFloor()
	if judged {
		entry.segs, entry.retransSegs = stats.SegsOut, stats.RetransSegs
		entry.bytesSent, entry.bytesRetrans = stats.BytesSent, stats.BytesRetrans
	} // else the anchor stays and the window keeps accumulating
	s.storeLocked(elem, entry)
	if !judged {
		return nil
	}
	return &window
}

func (s *LossSampler) storeLocked(elem *list.Element[lossSamplerEntry], entry lossSamplerEntry) {
	if elem != nil {
		elem.Value = entry
		s.order.MoveToBack(elem)
		return
	}
	if len(s.entries) >= lossSamplerCapacity {
		oldest := s.order.Front()
		s.order.Remove(oldest)
		delete(s.entries, oldest.Value.source)
	}
	s.entries[entry.source] = s.order.PushBack(entry)
}
