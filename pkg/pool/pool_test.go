package pool

import (
	"sync"
	"testing"
)

// TestBufferPool verifies basic functionality of the buffer pool
func TestBufferPool(t *testing.T) {
	pool := NewBufferPool(1024)

	// Test Get returns correct size
	buf := pool.Get()
	if len(buf) != 1024 {
		t.Errorf("expected buffer length 1024, got %d", len(buf))
	}
	if cap(buf) != 1024 {
		t.Errorf("expected buffer capacity 1024, got %d", cap(buf))
	}

	// Test Put and reuse
	pool.Put(buf)
	buf2 := pool.Get()
	if len(buf2) != 1024 {
		t.Errorf("expected reused buffer length 1024, got %d", len(buf2))
	}
	pool.Put(buf2)
}

// TestBufferPoolConcurrent tests concurrent access
func TestBufferPoolConcurrent(t *testing.T) {
	pool := NewBufferPool(2048)
	const numGoroutines = 100
	const numOps = 1000

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < numOps; j++ {
				buf := pool.Get()
				if len(buf) != 2048 {
					t.Errorf("expected buffer length 2048, got %d", len(buf))
				}
				pool.Put(buf)
			}
		}()
	}

	wg.Wait()
}

// TestPredefinedPools tests the pre-configured pool instances
func TestPredefinedPools(t *testing.T) {
	// Test SegmentPool
	segBuf := SegmentPool.Get()
	if len(segBuf) != 2048 {
		t.Errorf("SegmentPool: expected buffer length 2048, got %d", len(segBuf))
	}
	SegmentPool.Put(segBuf)

	// Test TUNPool
	tunBuf := TUNPool.Get()
	if len(tunBuf) != 65536 {
		t.Errorf("TUNPool: expected buffer length 65536, got %d", len(tunBuf))
	}
	TUNPool.Put(tunBuf)
}

// BenchmarkPoolGetPut benchmarks the buffer pool to verify GC pressure reduction
func BenchmarkPoolGetPut(b *testing.B) {
	pool := NewBufferPool(2048)
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		buf := pool.Get()
		pool.Put(buf)
	}
}

// BenchmarkMakeSlice benchmarks raw slice allocation for comparison
func BenchmarkMakeSlice(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		buf := make([]byte, 2048)
		_ = buf
	}
}

// BenchmarkPoolGetPutParallel benchmarks concurrent access to the buffer pool
func BenchmarkPoolGetPutParallel(b *testing.B) {
	pool := NewBufferPool(2048)
	b.ResetTimer()
	b.ReportAllocs()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			buf := pool.Get()
			pool.Put(buf)
		}
	})
}

// BenchmarkMakeSliceParallel benchmarks raw slice allocation in parallel
func BenchmarkMakeSliceParallel(b *testing.B) {
	b.ReportAllocs()

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			buf := make([]byte, 2048)
			_ = buf
		}
	})
}

// BenchmarkSegmentPool benchmarks the pre-configured SegmentPool
func BenchmarkSegmentPool(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		buf := SegmentPool.Get()
		SegmentPool.Put(buf)
	}
}

// BenchmarkTUNPool benchmarks the pre-configured TUNPool
func BenchmarkTUNPool(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		buf := TUNPool.Get()
		TUNPool.Put(buf)
	}
}

// BenchmarkPoolWithWork simulates realistic usage with data manipulation
func BenchmarkPoolWithWork(b *testing.B) {
	pool := NewBufferPool(2048)
	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		buf := pool.Get()
		// Simulate some work with the buffer
		for j := 0; j < len(buf); j += 64 {
			buf[j] = byte(i)
		}
		pool.Put(buf)
	}
}

// BenchmarkMakeSliceWithWork simulates realistic usage without pooling
func BenchmarkMakeSliceWithWork(b *testing.B) {
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		buf := make([]byte, 2048)
		// Simulate some work with the buffer
		for j := 0; j < len(buf); j += 64 {
			buf[j] = byte(i)
		}
		_ = buf
	}
}

// BenchmarkPoolVsMakeRealistic simulates realistic allocation patterns
// where buffers escape to heap (e.g., passed to goroutines)
func BenchmarkPoolVsMakeRealistic(b *testing.B) {
	b.Run("Pool", func(b *testing.B) {
		pool := NewBufferPool(2048)
		results := make(chan []byte, 100)

		b.ResetTimer()
		b.ReportAllocs()

		for i := 0; i < b.N; i++ {
			buf := pool.Get()
			// Simulate buffer escaping to goroutine
			go func(b []byte) {
				for j := range b {
					b[j] = 0
				}
				results <- b
			}(buf)

			select {
			case returnedBuf := <-results:
				pool.Put(returnedBuf)
			default:
			}
		}

		// Drain remaining buffers
		close(results)
		for buf := range results {
			pool.Put(buf)
		}
	})

	b.Run("Make", func(b *testing.B) {
		results := make(chan []byte, 100)

		b.ResetTimer()
		b.ReportAllocs()

		for i := 0; i < b.N; i++ {
			buf := make([]byte, 2048)
			// Simulate buffer escaping to goroutine
			go func(b []byte) {
				for j := range b {
					b[j] = 0
				}
				results <- b
			}(buf)

			select {
			case <-results:
			default:
			}
		}

		// Drain remaining buffers
		close(results)
		for range results {
		}
	})
}
