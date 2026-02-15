package fec

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/klauspost/reedsolomon"
)

var (
	ErrInvalidShard       = errors.New("invalid shard data")
	ErrMismatchedShardCount = errors.New("shard count mismatch")
	ErrInsufficientShards = errors.New("insufficient shards for reconstruction")
)

// fecGroup tracks shards for a single FEC group
type fecGroup struct {
	shards      [][]byte      // Received shards (nil for missing shards)
	received    []bool        // Track which shards have been received
	shardCount  uint8         // Total number of shards
	shardSize   int           // Size of each shard
	numReceived int           // Number of shards received
	createdAt   time.Time     // When this group was created
}

// Decoder implements FEC decoding using Reed-Solomon erasure coding
type Decoder struct {
	dataShards   int
	parityShards int
	totalShards  int
	dec          reedsolomon.Encoder // reedsolomon.Encoder can also decode

	mu     sync.Mutex
	groups map[uint16]*fecGroup // Active FEC groups being reconstructed

	groupTimeout time.Duration // How long to keep incomplete groups
}

// NewDecoder creates a new FEC decoder
// dataShards: number of data shards (must match encoder)
// parityShards: number of parity shards (must match encoder)
func NewDecoder(dataShards, parityShards int) (*Decoder, error) {
	if dataShards < 1 || parityShards < 1 {
		return nil, ErrInvalidShardCount
	}

	dec, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		return nil, fmt.Errorf("failed to create reed-solomon decoder: %w", err)
	}

	d := &Decoder{
		dataShards:   dataShards,
		parityShards: parityShards,
		totalShards:  dataShards + parityShards,
		dec:          dec,
		groups:       make(map[uint16]*fecGroup),
		groupTimeout: 5 * time.Second, // Default timeout
	}

	// Start background cleanup goroutine
	go d.cleanupExpiredGroups()

	return d, nil
}

// InsertShard inserts a received shard into the decoder
// Returns decoded payloads if enough shards have been received, nil otherwise
func (d *Decoder) InsertShard(shard EncodedShard) ([][]byte, error) {
	if shard.ShardIdx >= shard.ShardCount {
		return nil, ErrInvalidShard
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// Get or create FEC group
	group, exists := d.groups[shard.GroupID]
	if !exists {
		// Create new group
		group = &fecGroup{
			shards:      make([][]byte, d.totalShards),
			received:    make([]bool, d.totalShards),
			shardCount:  shard.ShardCount,
			shardSize:   len(shard.Data),
			numReceived: 0,
			createdAt:   time.Now(),
		}
		d.groups[shard.GroupID] = group
	}

	// Validate shard count consistency
	if shard.ShardCount != group.shardCount {
		return nil, ErrMismatchedShardCount
	}

	// Check if we already have this shard
	if group.received[shard.ShardIdx] {
		// Duplicate shard, ignore
		return nil, nil
	}

	// Store the shard
	group.shards[shard.ShardIdx] = make([]byte, len(shard.Data))
	copy(group.shards[shard.ShardIdx], shard.Data)
	group.received[shard.ShardIdx] = true
	group.numReceived++

	// Check if we have enough shards to reconstruct
	if group.numReceived >= d.dataShards {
		// Attempt reconstruction
		payloads, err := d.reconstructGroup(shard.GroupID, group)
		if err != nil {
			return nil, err
		}

		// Clean up the group after successful reconstruction
		delete(d.groups, shard.GroupID)

		return payloads, nil
	}

	// Not enough shards yet
	return nil, nil
}

// reconstructGroup attempts to reconstruct the original payloads from received shards
func (d *Decoder) reconstructGroup(groupID uint16, group *fecGroup) ([][]byte, error) {
	// Fill in missing shards with nil (reedsolomon will reconstruct them)
	shards := make([][]byte, d.totalShards)
	for i := 0; i < d.totalShards; i++ {
		if group.received[i] {
			shards[i] = group.shards[i]
		} else {
			shards[i] = nil
		}
	}

	// Verify we have enough shards
	if group.numReceived < d.dataShards {
		return nil, ErrInsufficientShards
	}

	// Reconstruct missing shards
	if err := d.dec.Reconstruct(shards); err != nil {
		return nil, fmt.Errorf("reed-solomon reconstruction failed: %w", err)
	}

	// Verify the reconstruction
	ok, err := d.dec.Verify(shards)
	if err != nil {
		return nil, fmt.Errorf("reed-solomon verification failed: %w", err)
	}
	if !ok {
		return nil, errors.New("reed-solomon verification failed: data corruption detected")
	}

	// Extract data shards (skip empty/padding shards)
	payloads := make([][]byte, 0, d.dataShards)
	for i := 0; i < d.dataShards; i++ {
		// Remove trailing zeros (padding) - find actual data length
		data := shards[i]
		dataLen := len(data)

		// Skip completely empty shards
		allZero := true
		for j := 0; j < len(data); j++ {
			if data[j] != 0 {
				allZero = false
				break
			}
		}

		if !allZero {
			// Keep the full shard data (caller is responsible for framing)
			payload := make([]byte, dataLen)
			copy(payload, data)
			payloads = append(payloads, payload)
		}
	}

	return payloads, nil
}

// cleanupExpiredGroups removes FEC groups that haven't completed within the timeout
func (d *Decoder) cleanupExpiredGroups() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		d.mu.Lock()
		now := time.Now()
		for groupID, group := range d.groups {
			if now.Sub(group.createdAt) > d.groupTimeout {
				// Group has expired, remove it
				delete(d.groups, groupID)
			}
		}
		d.mu.Unlock()
	}
}

// SetGroupTimeout sets the timeout for incomplete FEC groups
func (d *Decoder) SetGroupTimeout(timeout time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groupTimeout = timeout
}

// GetPendingGroups returns the number of incomplete FEC groups
func (d *Decoder) GetPendingGroups() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.groups)
}
