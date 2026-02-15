package pool

import (
	"sync"
)

// BufferPool manages a pool of byte buffers of a specific size.
// It uses sync.Pool internally to reduce GC pressure from frequent allocations.
type BufferPool struct {
	pool *sync.Pool
	size int
}

// NewBufferPool creates a new buffer pool for buffers of the specified size.
// The size parameter determines the capacity of buffers returned by Get().
func NewBufferPool(size int) *BufferPool {
	return &BufferPool{
		size: size,
		pool: &sync.Pool{
			New: func() interface{} {
				buf := make([]byte, size)
				return &buf
			},
		},
	}
}

// Get retrieves a buffer from the pool.
// The returned buffer has the capacity specified in NewBufferPool.
// Callers should call Put() to return the buffer when done.
func (p *BufferPool) Get() []byte {
	buf := p.pool.Get().(*[]byte)
	return (*buf)[:p.size]
}

// Put returns a buffer to the pool for reuse.
// The buffer should have been obtained from Get().
// After calling Put, the caller should not use the buffer anymore.
func (p *BufferPool) Put(buf []byte) {
	// Reset the buffer to its full capacity before returning to pool
	buf = buf[:cap(buf)]
	p.pool.Put(&buf)
}

// Common buffer pool instances for different use cases
var (
	// SegmentPool provides 2KB buffers for network segments
	SegmentPool = NewBufferPool(2048)

	// TUNPool provides 64KB buffers for TUN device I/O
	TUNPool = NewBufferPool(65536)
)
