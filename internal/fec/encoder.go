package fec

import (
	"errors"
	"fmt"

	"github.com/klauspost/reedsolomon"
)

var (
	ErrInvalidShardCount = errors.New("invalid shard count: must be at least 1")
	ErrNoPayloads        = errors.New("no payloads to encode")
	ErrTooManyPayloads   = errors.New("too many payloads for data shards")
)

// EncodedShard represents a single FEC-encoded shard
type EncodedShard struct {
	GroupID    uint16 // Unique identifier for this FEC group
	ShardIdx   uint8  // Index of this shard (0 to ShardCount-1)
	ShardCount uint8  // Total number of shards (data + parity)
	Data       []byte // Shard data
}

// Encoder implements FEC encoding using Reed-Solomon erasure coding
type Encoder struct {
	dataShards   int
	parityShards int
	totalShards  int
	enc          reedsolomon.Encoder
	groupID      uint16 // Incrementing group ID counter
}

// NewEncoder creates a new FEC encoder
// dataShards: number of data shards (must be >= 1)
// parityShards: number of parity/redundancy shards (must be >= 1)
func NewEncoder(dataShards, parityShards int) (*Encoder, error) {
	if dataShards < 1 || parityShards < 1 {
		return nil, ErrInvalidShardCount
	}

	enc, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		return nil, fmt.Errorf("failed to create reed-solomon encoder: %w", err)
	}

	return &Encoder{
		dataShards:   dataShards,
		parityShards: parityShards,
		totalShards:  dataShards + parityShards,
		enc:          enc,
		groupID:      0,
	}, nil
}

// Encode encodes a batch of payloads into FEC shards
// Returns encoded shards that can be transmitted independently
// The number of payloads must not exceed dataShards
func (e *Encoder) Encode(payloads [][]byte) ([]EncodedShard, error) {
	if len(payloads) == 0 {
		return nil, ErrNoPayloads
	}
	if len(payloads) > e.dataShards {
		return nil, ErrTooManyPayloads
	}

	// Find the maximum payload size for padding
	maxSize := 0
	for _, payload := range payloads {
		if len(payload) > maxSize {
			maxSize = len(payload)
		}
	}

	// Create shards slice with proper padding
	shards := make([][]byte, e.totalShards)

	// Copy payloads into data shards with padding
	for i := 0; i < e.dataShards; i++ {
		shards[i] = make([]byte, maxSize)
		if i < len(payloads) {
			copy(shards[i], payloads[i])
		}
		// Empty payloads are already zero-padded
	}

	// Create parity shards (will be filled by Encode)
	for i := e.dataShards; i < e.totalShards; i++ {
		shards[i] = make([]byte, maxSize)
	}

	// Perform Reed-Solomon encoding
	if err := e.enc.Encode(shards); err != nil {
		return nil, fmt.Errorf("reed-solomon encoding failed: %w", err)
	}

	// Assign group ID and increment for next batch
	currentGroupID := e.groupID
	e.groupID++

	// Convert to EncodedShard structures
	result := make([]EncodedShard, e.totalShards)
	for i := 0; i < e.totalShards; i++ {
		result[i] = EncodedShard{
			GroupID:    currentGroupID,
			ShardIdx:   uint8(i),
			ShardCount: uint8(e.totalShards),
			Data:       shards[i],
		}
	}

	return result, nil
}
