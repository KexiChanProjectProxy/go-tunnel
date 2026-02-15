package crypto

import (
	"sync"
)

const (
	// ReplayWindowSize is the size of the sliding window in bits
	ReplayWindowSize = 2048
	// windowWords is the number of uint64s needed for the bitmap
	windowWords = ReplayWindowSize / 64
)

// ReplayFilter implements anti-replay protection using a sliding window bitmap.
// It tracks recently seen packet counters and rejects duplicates or old packets.
type ReplayFilter struct {
	mu          sync.Mutex
	bitmap      [windowWords]uint64
	windowTop   uint64
	initialized bool
}

// NewReplayFilter creates a new replay filter with a 2048-bit sliding window.
func NewReplayFilter() *ReplayFilter {
	return &ReplayFilter{
		initialized: false,
	}
}

// Check verifies if a counter is acceptable (not a replay).
// Returns true if the counter is new and should be accepted.
// Returns false if it's a duplicate or too old.
// This method is thread-safe.
func (rf *ReplayFilter) Check(counter uint64) bool {
	rf.mu.Lock()
	defer rf.mu.Unlock()

	// First packet: initialize window
	if !rf.initialized {
		rf.windowTop = counter
		rf.setBit(counter)
		rf.initialized = true
		return true
	}

	// Packet is too old (beyond the window)
	if counter+ReplayWindowSize <= rf.windowTop {
		return false
	}

	// Packet is ahead of current window - slide window forward
	if counter > rf.windowTop {
		// Slide the window forward
		rf.slideWindow(counter)
		rf.windowTop = counter
		rf.setBit(counter)
		return true
	}

	// Packet is within current window
	// Check if we've already seen this counter
	if rf.getBit(counter) {
		return false // Duplicate
	}

	// New packet within window
	rf.setBit(counter)
	return true
}

// slideWindow advances the bitmap window to accommodate a new counter.
func (rf *ReplayFilter) slideWindow(newTop uint64) {
	if newTop <= rf.windowTop {
		return
	}

	shift := newTop - rf.windowTop

	// If shift is larger than window, clear everything
	if shift >= ReplayWindowSize {
		for i := range rf.bitmap {
			rf.bitmap[i] = 0
		}
		return
	}

	// Shift the bitmap
	wordShift := shift / 64
	bitShift := shift % 64

	if bitShift == 0 {
		// Clean word-aligned shift
		for i := windowWords - 1; i >= int(wordShift); i-- {
			rf.bitmap[i] = rf.bitmap[i-int(wordShift)]
		}
		for i := uint64(0); i < wordShift; i++ {
			rf.bitmap[i] = 0
		}
	} else {
		// Bit-level shift
		for i := windowWords - 1; i > int(wordShift); i-- {
			rf.bitmap[i] = (rf.bitmap[i-int(wordShift)] << bitShift) |
				(rf.bitmap[i-int(wordShift)-1] >> (64 - bitShift))
		}
		rf.bitmap[wordShift] = rf.bitmap[0] << bitShift
		for i := uint64(0); i < wordShift; i++ {
			rf.bitmap[i] = 0
		}
	}
}

// setBit marks a counter as seen in the bitmap.
func (rf *ReplayFilter) setBit(counter uint64) {
	if counter > rf.windowTop {
		return // Should not happen
	}

	offset := rf.windowTop - counter
	if offset >= ReplayWindowSize {
		return // Should not happen
	}

	wordIdx := offset / 64
	bitIdx := offset % 64
	rf.bitmap[wordIdx] |= 1 << bitIdx
}

// getBit checks if a counter has been seen.
func (rf *ReplayFilter) getBit(counter uint64) bool {
	if counter > rf.windowTop {
		return false
	}

	offset := rf.windowTop - counter
	if offset >= ReplayWindowSize {
		return false
	}

	wordIdx := offset / 64
	bitIdx := offset % 64
	return (rf.bitmap[wordIdx] & (1 << bitIdx)) != 0
}
