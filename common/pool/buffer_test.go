package pool

import (
	"bytes"
	"testing"

	"github.com/metacubex/mihomo/constant/features"
)

func TestResetBufferCapacity(t *testing.T) {
	for _, size := range []int{0, 16 << 10, 64 << 10, (64 << 10) + 1, 1 << 20} {
		buf := bytes.NewBuffer(make([]byte, size))
		resetBuffer(buf)
		want := size
		if features.WithLowMemory && size > 64<<10 {
			want = 0
		}
		if buf.Len() != 0 || buf.Cap() != want {
			t.Fatalf("size %d: len %d cap %d, want len 0 cap %d", size, buf.Len(), buf.Cap(), want)
		}
	}
}

func BenchmarkBufferReuse(b *testing.B) {
	block := make([]byte, 16<<10)
	b.ReportAllocs()
	for b.Loop() {
		buf := GetBuffer()
		buf.Write(block)
		PutBuffer(buf)
	}
}
