package tcpstats

import "testing"

// A socket shared by many streams is read whenever one of them closes. While one-shot
// sockets come and go and fill the sampler, it must keep its anchor: forgetting it would
// judge its whole lifetime, already counted once, as a fresh window.
func TestLossSamplerKeepsASocketInUse(t *testing.T) {
	s := NewLossSampler()
	const shared = uint64(42)
	if first := s.Consume(shared, &Stats{SegsOut: 10000, RetransSegs: 900}); first == nil || first.RetransSegs != 900 {
		t.Fatalf("first window = %+v", first)
	}

	oneShot := &Stats{SegsOut: 10}
	for i := range 3 * lossSamplerCapacity {
		s.Consume(uint64(1000+i), oneShot)
		if i%1000 == 0 { // a stream on the shared socket closes, below the window floor
			if window := s.Consume(shared, &Stats{SegsOut: 10001, RetransSegs: 900}); window != nil {
				t.Fatalf("a read below the floor was judged: %+v", window)
			}
		}
	}
	if len(s.entries) > lossSamplerCapacity || s.order.Len() != len(s.entries) {
		t.Fatalf("%d entries, %d in order, capacity %d", len(s.entries), s.order.Len(), lossSamplerCapacity)
	}

	second := s.Consume(shared, &Stats{SegsOut: 10064, RetransSegs: 900})
	if second == nil || second.RetransSegs != 0 || second.SegsOut != 64 {
		t.Fatalf("second window = %+v, want 0 retransmits of 64 segments", second)
	}
}

func BenchmarkLossSamplerFull(b *testing.B) {
	s := NewLossSampler()
	stats := &Stats{SegsOut: 10, RetransSegs: 1}
	for i := 1; i <= lossSamplerCapacity; i++ {
		s.Consume(uint64(i), stats)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Consume(1<<32+uint64(i), stats) // new sockets; the constant is uint64 so 32-bit builds compile
	}
}
