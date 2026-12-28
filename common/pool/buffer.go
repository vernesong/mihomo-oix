package pool

import (
	"bytes"
	"sync"

	"github.com/metacubex/mihomo/constant/features"
)

var bufferPool = sync.Pool{New: func() any { return &bytes.Buffer{} }}

func GetBuffer() *bytes.Buffer {
	return bufferPool.Get().(*bytes.Buffer)
}

func PutBuffer(buf *bytes.Buffer) {
	resetBuffer(buf)
	bufferPool.Put(buf)
}

func resetBuffer(buf *bytes.Buffer) {
	if features.WithLowMemory && buf.Cap() > 64<<10 {
		*buf = bytes.Buffer{}
		return
	}
	buf.Reset()
}
