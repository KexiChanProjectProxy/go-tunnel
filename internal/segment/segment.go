package segment

import (
	"sync/atomic"
)

// Fragment represents a single fragment of a segmented packet
type Fragment struct {
	PacketID  uint16
	FragIdx   uint8
	FragCount uint8
	Data      []byte
}

// Segmenter handles packet segmentation
type Segmenter struct {
	maxPayload uint16
	nextID     atomic.Uint32
}

// NewSegmenter creates a new Segmenter with the specified maximum payload size
func NewSegmenter(maxPayload uint16) *Segmenter {
	return &Segmenter{
		maxPayload: maxPayload,
	}
}

// Segment splits data into fragments based on maxPayload size
func (s *Segmenter) Segment(data []byte) []Fragment {
	if len(data) == 0 {
		return nil
	}

	// Calculate number of fragments needed
	dataLen := len(data)
	fragCount := (dataLen + int(s.maxPayload) - 1) / int(s.maxPayload)

	// Limit to 255 fragments (uint8 max)
	if fragCount > 255 {
		fragCount = 255
	}

	// Get next packet ID (wraps around at uint16 max)
	packetID := uint16(s.nextID.Add(1))

	fragments := make([]Fragment, 0, fragCount)
	offset := 0

	for i := 0; i < fragCount && offset < dataLen; i++ {
		end := offset + int(s.maxPayload)
		if end > dataLen {
			end = dataLen
		}

		frag := Fragment{
			PacketID:  packetID,
			FragIdx:   uint8(i),
			FragCount: uint8(fragCount),
			Data:      make([]byte, end-offset),
		}
		copy(frag.Data, data[offset:end])

		fragments = append(fragments, frag)
		offset = end
	}

	return fragments
}
