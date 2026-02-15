package segment

import (
	"sync"
	"time"
)

const (
	// DefaultTimeout is the default timeout for incomplete packets
	DefaultTimeout = 1 * time.Second
	// SweepInterval is how often we check for expired packets
	SweepInterval = 250 * time.Millisecond
	// MaxConcurrentEntries is the maximum number of packets being reassembled
	MaxConcurrentEntries = 256
)

type fragmentSet struct {
	fragments  map[uint8]Fragment
	fragCount  uint8
	lastUpdate time.Time
}

// ReassemblyTable manages packet reassembly
type ReassemblyTable struct {
	mu      sync.Mutex
	packets map[uint16]*fragmentSet
	timeout time.Duration
	stop    chan struct{}
	wg      sync.WaitGroup
}

// NewReassemblyTable creates a new ReassemblyTable with cleanup goroutine
func NewReassemblyTable() *ReassemblyTable {
	return NewReassemblyTableWithTimeout(DefaultTimeout)
}

// NewReassemblyTableWithTimeout creates a new ReassemblyTable with custom timeout
func NewReassemblyTableWithTimeout(timeout time.Duration) *ReassemblyTable {
	rt := &ReassemblyTable{
		packets: make(map[uint16]*fragmentSet),
		timeout: timeout,
		stop:    make(chan struct{}),
	}

	// Start cleanup goroutine
	rt.wg.Add(1)
	go rt.cleanupLoop()

	return rt
}

// Insert adds a fragment to the reassembly table
// Returns (complete packet data, true) when all fragments have arrived
// Returns (nil, false) if more fragments are needed
func (rt *ReassemblyTable) Insert(frag Fragment) ([]byte, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	// Check if we're at capacity and this is a new packet
	if len(rt.packets) >= MaxConcurrentEntries {
		if _, exists := rt.packets[frag.PacketID]; !exists {
			// Drop fragment if at capacity
			return nil, false
		}
	}

	// Get or create fragment set
	fs, exists := rt.packets[frag.PacketID]
	if !exists {
		fs = &fragmentSet{
			fragments:  make(map[uint8]Fragment),
			fragCount:  frag.FragCount,
			lastUpdate: time.Now(),
		}
		rt.packets[frag.PacketID] = fs
	}

	// Update timestamp
	fs.lastUpdate = time.Now()

	// Check for fragment count mismatch
	if fs.fragCount != frag.FragCount {
		// Inconsistent fragment count, delete entry
		delete(rt.packets, frag.PacketID)
		return nil, false
	}

	// Check if fragment index is valid
	if frag.FragIdx >= frag.FragCount {
		return nil, false
	}

	// Insert fragment (ignore duplicates by overwriting)
	fs.fragments[frag.FragIdx] = frag

	// Check if we have all fragments
	if len(fs.fragments) == int(fs.fragCount) {
		// Reassemble the packet
		totalSize := 0
		for i := uint8(0); i < fs.fragCount; i++ {
			f, ok := fs.fragments[i]
			if !ok {
				// Missing fragment
				return nil, false
			}
			totalSize += len(f.Data)
		}

		data := make([]byte, 0, totalSize)
		for i := uint8(0); i < fs.fragCount; i++ {
			data = append(data, fs.fragments[i].Data...)
		}

		// Remove from table
		delete(rt.packets, frag.PacketID)

		return data, true
	}

	return nil, false
}

// cleanupLoop periodically removes expired incomplete packets
func (rt *ReassemblyTable) cleanupLoop() {
	defer rt.wg.Done()

	ticker := time.NewTicker(SweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rt.cleanup()
		case <-rt.stop:
			return
		}
	}
}

// cleanup removes expired packets
func (rt *ReassemblyTable) cleanup() {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	now := time.Now()
	for packetID, fs := range rt.packets {
		if now.Sub(fs.lastUpdate) > rt.timeout {
			delete(rt.packets, packetID)
		}
	}
}

// Close stops the cleanup goroutine
func (rt *ReassemblyTable) Close() {
	close(rt.stop)
	rt.wg.Wait()
}

// Len returns the number of packets currently being reassembled
func (rt *ReassemblyTable) Len() int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return len(rt.packets)
}
