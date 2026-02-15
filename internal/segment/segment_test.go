package segment

import (
	"crypto/rand"
	"testing"
	"time"
)

// TestSegmentReassemble tests that reassemble(segment(data)) == data
func TestSegmentReassemble(t *testing.T) {
	testCases := []struct {
		name       string
		dataSize   int
		maxPayload uint16
	}{
		{"empty", 0, 100},
		{"single fragment", 50, 100},
		{"exact boundary", 100, 100},
		{"two fragments", 150, 100},
		{"multiple fragments", 1000, 100},
		{"small payload", 1000, 10},
		{"large payload", 10000, 1400},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Generate random data
			data := make([]byte, tc.dataSize)
			if tc.dataSize > 0 {
				rand.Read(data)
			}

			// Segment
			segmenter := NewSegmenter(tc.maxPayload)
			fragments := segmenter.Segment(data)

			if tc.dataSize == 0 {
				if fragments != nil {
					t.Fatalf("expected nil fragments for empty data, got %d fragments", len(fragments))
				}
				return
			}

			// Reassemble
			rt := NewReassemblyTable()
			defer rt.Close()

			var result []byte
			var complete bool

			for i, frag := range fragments {
				result, complete = rt.Insert(frag)
				if i < len(fragments)-1 {
					if complete {
						t.Fatalf("packet completed prematurely at fragment %d/%d", i, len(fragments))
					}
				} else {
					if !complete {
						t.Fatalf("packet not complete after all fragments inserted")
					}
				}
			}

			// Verify
			if len(result) != len(data) {
				t.Fatalf("reassembled data length mismatch: got %d, want %d", len(result), len(data))
			}

			for i := range data {
				if result[i] != data[i] {
					t.Fatalf("data mismatch at byte %d: got %02x, want %02x", i, result[i], data[i])
				}
			}
		})
	}
}

// TestOutOfOrderFragments tests reassembly with fragments arriving out of order
func TestOutOfOrderFragments(t *testing.T) {
	data := make([]byte, 500)
	rand.Read(data)

	segmenter := NewSegmenter(100)
	fragments := segmenter.Segment(data)

	// Shuffle fragments (reverse order)
	for i, j := 0, len(fragments)-1; i < j; i, j = i+1, j-1 {
		fragments[i], fragments[j] = fragments[j], fragments[i]
	}

	rt := NewReassemblyTable()
	defer rt.Close()

	var result []byte
	var complete bool

	for i, frag := range fragments {
		result, complete = rt.Insert(frag)
		if i < len(fragments)-1 {
			if complete {
				t.Fatalf("packet completed prematurely")
			}
		} else {
			if !complete {
				t.Fatalf("packet not complete after all fragments")
			}
		}
	}

	// Verify
	if len(result) != len(data) {
		t.Fatalf("reassembled data length mismatch: got %d, want %d", len(result), len(data))
	}

	for i := range data {
		if result[i] != data[i] {
			t.Fatalf("data mismatch at byte %d", i)
		}
	}
}

// TestDuplicateFragments tests that duplicate fragments are handled correctly
func TestDuplicateFragments(t *testing.T) {
	data := make([]byte, 300)
	rand.Read(data)

	segmenter := NewSegmenter(100)
	fragments := segmenter.Segment(data)

	rt := NewReassemblyTable()
	defer rt.Close()

	// Insert first fragment twice
	result, complete := rt.Insert(fragments[0])
	if complete {
		t.Fatalf("packet should not be complete after first fragment")
	}

	result, complete = rt.Insert(fragments[0])
	if complete {
		t.Fatalf("packet should not be complete after duplicate fragment")
	}

	// Insert remaining fragments
	for i := 1; i < len(fragments); i++ {
		result, complete = rt.Insert(fragments[i])
	}

	if !complete {
		t.Fatalf("packet not complete after all fragments")
	}

	// Verify
	if len(result) != len(data) {
		t.Fatalf("reassembled data length mismatch: got %d, want %d", len(result), len(data))
	}

	for i := range data {
		if result[i] != data[i] {
			t.Fatalf("data mismatch at byte %d", i)
		}
	}
}

// TestTimeout tests that incomplete packets are cleaned up
func TestTimeout(t *testing.T) {
	timeout := 100 * time.Millisecond
	rt := NewReassemblyTableWithTimeout(timeout)
	defer rt.Close()

	data := make([]byte, 300)
	rand.Read(data)

	segmenter := NewSegmenter(100)
	fragments := segmenter.Segment(data)

	// Insert only first fragment
	result, complete := rt.Insert(fragments[0])
	if complete {
		t.Fatalf("packet should not be complete")
	}
	if result != nil {
		t.Fatalf("result should be nil for incomplete packet")
	}

	// Verify packet is in table
	if rt.Len() != 1 {
		t.Fatalf("expected 1 packet in table, got %d", rt.Len())
	}

	// Wait for timeout + sweep interval
	time.Sleep(timeout + SweepInterval + 50*time.Millisecond)

	// Verify packet was cleaned up
	if rt.Len() != 0 {
		t.Fatalf("expected 0 packets in table after timeout, got %d", rt.Len())
	}
}

// TestMaxConcurrentEntries tests the capacity limit
func TestMaxConcurrentEntries(t *testing.T) {
	rt := NewReassemblyTable()
	defer rt.Close()

	segmenter := NewSegmenter(100)

	// Fill up to capacity
	for i := 0; i < MaxConcurrentEntries; i++ {
		data := make([]byte, 200)
		rand.Read(data)
		fragments := segmenter.Segment(data)
		// Insert only first fragment to keep packet incomplete
		rt.Insert(fragments[0])
	}

	if rt.Len() != MaxConcurrentEntries {
		t.Fatalf("expected %d packets, got %d", MaxConcurrentEntries, rt.Len())
	}

	// Try to add one more (should be dropped)
	data := make([]byte, 200)
	rand.Read(data)
	fragments := segmenter.Segment(data)
	rt.Insert(fragments[0])

	// Should still be at capacity (new packet dropped)
	if rt.Len() != MaxConcurrentEntries {
		t.Fatalf("expected %d packets after capacity exceeded, got %d", MaxConcurrentEntries, rt.Len())
	}
}

// TestFragmentCountMismatch tests handling of inconsistent fragment counts
func TestFragmentCountMismatch(t *testing.T) {
	rt := NewReassemblyTable()
	defer rt.Close()

	// Create two fragments with same PacketID but different FragCount
	frag1 := Fragment{
		PacketID:  1,
		FragIdx:   0,
		FragCount: 2,
		Data:      []byte("first"),
	}

	frag2 := Fragment{
		PacketID:  1,
		FragIdx:   1,
		FragCount: 3, // Different count!
		Data:      []byte("second"),
	}

	// Insert first fragment
	_, complete := rt.Insert(frag1)
	if complete {
		t.Fatalf("should not be complete")
	}

	// Insert second fragment with mismatched count
	_, complete = rt.Insert(frag2)
	if complete {
		t.Fatalf("should not be complete with mismatched count")
	}

	// Packet should have been deleted due to mismatch
	if rt.Len() != 0 {
		t.Fatalf("expected packet to be deleted after count mismatch, got %d packets", rt.Len())
	}
}

// TestSegmentLargeData tests segmentation of data larger than max fragments
func TestSegmentLargeData(t *testing.T) {
	// Create data that would need more than 255 fragments
	segmenter := NewSegmenter(10)
	data := make([]byte, 3000) // Would need 300 fragments with payload=10
	rand.Read(data)

	fragments := segmenter.Segment(data)

	// Should be capped at 255 fragments
	if len(fragments) != 255 {
		t.Fatalf("expected 255 fragments, got %d", len(fragments))
	}

	// Each fragment should have FragCount = 255
	for _, frag := range fragments {
		if frag.FragCount != 255 {
			t.Fatalf("expected FragCount=255, got %d", frag.FragCount)
		}
	}
}

// TestPacketIDWraparound tests that packet IDs wrap around correctly
func TestPacketIDWraparound(t *testing.T) {
	segmenter := NewSegmenter(100)

	// Set the counter close to uint16 max
	segmenter.nextID.Store(uint32(65534))

	data := make([]byte, 50)
	rand.Read(data)

	// Generate three packets
	frags1 := segmenter.Segment(data)
	frags2 := segmenter.Segment(data)
	frags3 := segmenter.Segment(data)

	// IDs should be 65535, 0, 1 (wrapping around)
	if frags1[0].PacketID != 65535 {
		t.Fatalf("expected PacketID=65535, got %d", frags1[0].PacketID)
	}
	if frags2[0].PacketID != 0 {
		t.Fatalf("expected PacketID=0, got %d", frags2[0].PacketID)
	}
	if frags3[0].PacketID != 1 {
		t.Fatalf("expected PacketID=1, got %d", frags3[0].PacketID)
	}
}
