package fec

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestEncodeDecode_RoundTrip(t *testing.T) {
	dataShards := 4
	parityShards := 2

	enc, err := NewEncoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create encoder: %v", err)
	}

	dec, err := NewDecoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}

	// Create test payloads
	payloads := [][]byte{
		[]byte("Hello, World!"),
		[]byte("This is a test"),
		[]byte("FEC encoding works"),
		[]byte("Reed-Solomon is cool"),
	}

	// Encode
	shards, err := enc.Encode(payloads)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}

	if len(shards) != dataShards+parityShards {
		t.Fatalf("Expected %d shards, got %d", dataShards+parityShards, len(shards))
	}

	// Decode with all shards
	var decoded [][]byte
	for _, shard := range shards {
		result, err := dec.InsertShard(shard)
		if err != nil {
			t.Fatalf("Failed to insert shard: %v", err)
		}
		if result != nil {
			decoded = result
			break
		}
	}

	if decoded == nil {
		t.Fatal("Failed to decode payloads")
	}

	if len(decoded) != len(payloads) {
		t.Fatalf("Expected %d decoded payloads, got %d", len(payloads), len(decoded))
	}

	// Verify decoded data matches original
	for i, original := range payloads {
		// Trim padding from decoded data
		decodedData := bytes.TrimRight(decoded[i], "\x00")
		if !bytes.Equal(decodedData, original) {
			t.Errorf("Payload %d mismatch: expected %q, got %q", i, original, decodedData)
		}
	}
}

func TestDecode_WithPacketLoss(t *testing.T) {
	dataShards := 5
	parityShards := 3

	enc, err := NewEncoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create encoder: %v", err)
	}

	payloads := [][]byte{
		[]byte("Packet 1"),
		[]byte("Packet 2 with more data"),
		[]byte("Packet 3"),
		[]byte("Packet 4 is here"),
		[]byte("Packet 5 final"),
	}

	shards, err := enc.Encode(payloads)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}

	// Test recovery with 1, 2, and 3 dropped shards (up to parityShards)
	testCases := []struct {
		name         string
		dropIndices  []int
		shouldRecover bool
	}{
		{"No loss", []int{}, true},
		{"Drop 1 shard", []int{0}, true},
		{"Drop 2 shards", []int{1, 3}, true},
		{"Drop 3 shards", []int{0, 2, 4}, true},
		{"Drop 4 shards (too many)", []int{0, 1, 2, 3}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dec, _ := NewDecoder(dataShards, parityShards)

			// Create dropped shard map
			dropped := make(map[int]bool)
			for _, idx := range tc.dropIndices {
				dropped[idx] = true
			}

			// Insert non-dropped shards
			var decoded [][]byte
			for i, shard := range shards {
				if dropped[i] {
					continue // Simulate packet loss
				}

				result, err := dec.InsertShard(shard)
				if err != nil {
					t.Fatalf("Failed to insert shard: %v", err)
				}
				if result != nil {
					decoded = result
					break
				}
			}

			if tc.shouldRecover {
				if decoded == nil {
					t.Fatal("Expected successful recovery, but got nil")
				}

				if len(decoded) != len(payloads) {
					t.Fatalf("Expected %d decoded payloads, got %d", len(payloads), len(decoded))
				}

				// Verify decoded data
				for i, original := range payloads {
					decodedData := bytes.TrimRight(decoded[i], "\x00")
					if !bytes.Equal(decodedData, original) {
						t.Errorf("Payload %d mismatch: expected %q, got %q", i, original, decodedData)
					}
				}
			} else {
				if decoded != nil {
					t.Fatal("Expected recovery to fail with too many dropped shards")
				}
			}
		})
	}
}

func TestDecode_GracefulFailure(t *testing.T) {
	dataShards := 4
	parityShards := 2

	enc, err := NewEncoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create encoder: %v", err)
	}

	dec, err := NewDecoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create decoder: %v", err)
	}

	payloads := [][]byte{
		[]byte("Data 1"),
		[]byte("Data 2"),
		[]byte("Data 3"),
		[]byte("Data 4"),
	}

	shards, err := enc.Encode(payloads)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}

	// Drop 3 shards (more than parityShards=2), should fail to decode
	// Keep only shards at indices 0, 1, 2 (only 3 shards, need 4)
	for i := 0; i < 3; i++ {
		result, err := dec.InsertShard(shards[i])
		if err != nil {
			t.Fatalf("Failed to insert shard: %v", err)
		}
		if result != nil {
			t.Fatal("Should not be able to decode with insufficient shards")
		}
	}

	// Verify no decoding happened
	if dec.GetPendingGroups() != 1 {
		t.Errorf("Expected 1 pending group, got %d", dec.GetPendingGroups())
	}
}

func TestEncode_VariousPayloadSizes(t *testing.T) {
	dataShards := 3
	parityShards := 2

	enc, err := NewEncoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create encoder: %v", err)
	}

	testCases := []struct {
		name     string
		payloads [][]byte
	}{
		{
			name: "Small payloads",
			payloads: [][]byte{
				[]byte("A"),
				[]byte("BB"),
				[]byte("CCC"),
			},
		},
		{
			name: "Mixed sizes",
			payloads: [][]byte{
				[]byte("Short"),
				[]byte("This is a much longer payload with lots of data"),
				[]byte("Med"),
			},
		},
		{
			name: "Large payloads",
			payloads: [][]byte{
				make([]byte, 1024),
				make([]byte, 2048),
				make([]byte, 512),
			},
		},
		{
			name: "Single payload",
			payloads: [][]byte{
				[]byte("Only one payload"),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Fill large payloads with random data
			for _, p := range tc.payloads {
				if len(p) > 100 {
					rand.Read(p)
				}
			}

			shards, err := enc.Encode(tc.payloads)
			if err != nil {
				t.Fatalf("Failed to encode: %v", err)
			}

			// All shards should be same size (padded to largest)
			expectedSize := 0
			for _, p := range tc.payloads {
				if len(p) > expectedSize {
					expectedSize = len(p)
				}
			}

			for i, shard := range shards {
				if len(shard.Data) != expectedSize {
					t.Errorf("Shard %d has size %d, expected %d", i, len(shard.Data), expectedSize)
				}
			}

			// Verify we can decode
			dec, _ := NewDecoder(dataShards, parityShards)
			var decoded [][]byte
			for _, shard := range shards {
				result, err := dec.InsertShard(shard)
				if err != nil {
					t.Fatalf("Failed to insert shard: %v", err)
				}
				if result != nil {
					decoded = result
					break
				}
			}

			if decoded == nil {
				t.Fatal("Failed to decode")
			}

			// Verify decoded payloads match (accounting for padding)
			for i, original := range tc.payloads {
				decodedData := bytes.TrimRight(decoded[i], "\x00")
				if !bytes.Equal(decodedData, original) {
					t.Errorf("Payload %d size mismatch: expected %d bytes, got %d bytes",
						i, len(original), len(decodedData))
				}
			}
		})
	}
}

func TestEncoder_ErrorCases(t *testing.T) {
	t.Run("Invalid shard counts", func(t *testing.T) {
		_, err := NewEncoder(0, 2)
		if err == nil {
			t.Error("Expected error for dataShards=0")
		}

		_, err = NewEncoder(2, 0)
		if err == nil {
			t.Error("Expected error for parityShards=0")
		}
	})

	t.Run("Empty payloads", func(t *testing.T) {
		enc, _ := NewEncoder(3, 2)
		_, err := enc.Encode([][]byte{})
		if err != ErrNoPayloads {
			t.Errorf("Expected ErrNoPayloads, got %v", err)
		}
	})

	t.Run("Too many payloads", func(t *testing.T) {
		enc, _ := NewEncoder(3, 2)
		payloads := [][]byte{
			[]byte("1"),
			[]byte("2"),
			[]byte("3"),
			[]byte("4"), // Too many for 3 data shards
		}
		_, err := enc.Encode(payloads)
		if err != ErrTooManyPayloads {
			t.Errorf("Expected ErrTooManyPayloads, got %v", err)
		}
	})
}

func TestDecoder_DuplicateShards(t *testing.T) {
	dataShards := 3
	parityShards := 2

	enc, _ := NewEncoder(dataShards, parityShards)
	dec, _ := NewDecoder(dataShards, parityShards)

	payloads := [][]byte{
		[]byte("Test 1"),
		[]byte("Test 2"),
		[]byte("Test 3"),
	}

	shards, err := enc.Encode(payloads)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}

	// Insert same shard twice
	dec.InsertShard(shards[0])
	dec.InsertShard(shards[0]) // Duplicate

	// Should still be able to decode with other shards
	dec.InsertShard(shards[1])
	result, err := dec.InsertShard(shards[2])
	if err != nil {
		t.Fatalf("Failed to decode: %v", err)
	}

	if result == nil {
		t.Fatal("Expected successful decode")
	}
}

func TestDecoder_MultipleGroups(t *testing.T) {
	dataShards := 3
	parityShards := 2

	enc, _ := NewEncoder(dataShards, parityShards)
	dec, _ := NewDecoder(dataShards, parityShards)

	// Encode two different groups
	group1Payloads := [][]byte{
		[]byte("Group 1 - Payload 1"),
		[]byte("Group 1 - Payload 2"),
		[]byte("Group 1 - Payload 3"),
	}

	group2Payloads := [][]byte{
		[]byte("Group 2 - Payload 1"),
		[]byte("Group 2 - Payload 2"),
		[]byte("Group 2 - Payload 3"),
	}

	group1Shards, _ := enc.Encode(group1Payloads)
	group2Shards, _ := enc.Encode(group2Payloads)

	// Interleave shards from both groups
	dec.InsertShard(group1Shards[0])
	dec.InsertShard(group2Shards[0])
	dec.InsertShard(group1Shards[1])
	dec.InsertShard(group2Shards[1])

	// Complete group 1
	result1, err := dec.InsertShard(group1Shards[2])
	if err != nil {
		t.Fatalf("Failed to decode group 1: %v", err)
	}
	if result1 == nil {
		t.Fatal("Expected group 1 to decode")
	}

	// Complete group 2
	result2, err := dec.InsertShard(group2Shards[2])
	if err != nil {
		t.Fatalf("Failed to decode group 2: %v", err)
	}
	if result2 == nil {
		t.Fatal("Expected group 2 to decode")
	}

	// Verify both groups decoded correctly
	for i, original := range group1Payloads {
		decoded := bytes.TrimRight(result1[i], "\x00")
		if !bytes.Equal(decoded, original) {
			t.Errorf("Group 1 payload %d mismatch", i)
		}
	}

	for i, original := range group2Payloads {
		decoded := bytes.TrimRight(result2[i], "\x00")
		if !bytes.Equal(decoded, original) {
			t.Errorf("Group 2 payload %d mismatch", i)
		}
	}
}

func TestDecoder_GroupTimeout(t *testing.T) {
	dataShards := 3
	parityShards := 2

	enc, _ := NewEncoder(dataShards, parityShards)
	dec, _ := NewDecoder(dataShards, parityShards)

	// Set a short timeout for testing
	dec.SetGroupTimeout(100 * time.Millisecond)

	payloads := [][]byte{
		[]byte("Will timeout"),
		[]byte("Not enough shards"),
		[]byte("Should be cleaned up"),
	}

	shards, _ := enc.Encode(payloads)

	// Insert only 1 shard (not enough to decode)
	dec.InsertShard(shards[0])

	// Should have 1 pending group
	if dec.GetPendingGroups() != 1 {
		t.Fatalf("Expected 1 pending group, got %d", dec.GetPendingGroups())
	}

	// Wait for timeout + cleanup cycle (cleanup runs every 1s)
	time.Sleep(1200 * time.Millisecond)

	// Group should be cleaned up
	if dec.GetPendingGroups() != 0 {
		t.Fatalf("Expected 0 pending groups after timeout, got %d", dec.GetPendingGroups())
	}
}

func TestDecoder_InvalidShards(t *testing.T) {
	dec, _ := NewDecoder(3, 2)

	// Invalid shard index
	invalidShard := EncodedShard{
		GroupID:    0,
		ShardIdx:   10, // Out of bounds
		ShardCount: 5,
		Data:       []byte("data"),
	}

	_, err := dec.InsertShard(invalidShard)
	if err != ErrInvalidShard {
		t.Errorf("Expected ErrInvalidShard, got %v", err)
	}
}

func BenchmarkEncode(b *testing.B) {
	enc, _ := NewEncoder(10, 4)

	payloads := make([][]byte, 10)
	for i := 0; i < 10; i++ {
		payloads[i] = make([]byte, 1400) // MTU-sized payloads
		rand.Read(payloads[i])
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		enc.Encode(payloads)
	}
}

func BenchmarkDecode(b *testing.B) {
	enc, _ := NewEncoder(10, 4)

	payloads := make([][]byte, 10)
	for i := 0; i < 10; i++ {
		payloads[i] = make([]byte, 1400)
		rand.Read(payloads[i])
	}

	shards, _ := enc.Encode(payloads)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec, _ := NewDecoder(10, 4)
		for _, shard := range shards {
			result, _ := dec.InsertShard(shard)
			if result != nil {
				break
			}
		}
	}
}
