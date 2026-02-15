package wire

import (
	"encoding/binary"
	"fmt"
)

// Packet type constants
const (
	TypeData          = 0x1
	TypeHandshakeInit = 0x2
	TypeHandshakeResp = 0x3
	TypeKeepalive     = 0x4
	TypeRekey         = 0x5
)

// Size constants
const (
	TunnelHeaderSize = 4
	CounterSize      = 8
	FECHeaderSize    = 4
	SegHeaderSize    = 4
	GCMTagSize       = 16
)

// TunnelHeader represents the main tunnel packet header (4 bytes)
// Layout: Version (4 bits) | Type (4 bits) | PeerID (16 bits) | Flags (8 bits)
type TunnelHeader struct {
	Version uint8  // 4 bits
	Type    uint8  // 4 bits
	PeerID  uint16 // 16 bits
	Flags   uint8  // 8 bits
}

// EncodeTunnelHeader encodes a TunnelHeader into a 4-byte buffer
// Returns error if the buffer is too small
func EncodeTunnelHeader(h *TunnelHeader, buf []byte) error {
	if len(buf) < TunnelHeaderSize {
		return fmt.Errorf("buffer too small: need %d bytes, got %d", TunnelHeaderSize, len(buf))
	}

	// Validate field sizes
	if h.Version > 0xF {
		return fmt.Errorf("version too large: %d (max 15)", h.Version)
	}
	if h.Type > 0xF {
		return fmt.Errorf("type too large: %d (max 15)", h.Type)
	}

	// Byte 0: Version (upper 4 bits) | Type (lower 4 bits)
	buf[0] = (h.Version << 4) | (h.Type & 0xF)

	// Bytes 1-2: PeerID (16 bits, big endian)
	binary.BigEndian.PutUint16(buf[1:3], h.PeerID)

	// Byte 3: Flags (8 bits)
	buf[3] = h.Flags

	return nil
}

// DecodeTunnelHeader decodes a TunnelHeader from a 4-byte buffer
// Returns error if the buffer is too small
func DecodeTunnelHeader(buf []byte) (*TunnelHeader, error) {
	if len(buf) < TunnelHeaderSize {
		return nil, fmt.Errorf("buffer too small: need %d bytes, got %d", TunnelHeaderSize, len(buf))
	}

	h := &TunnelHeader{}

	// Byte 0: Version (upper 4 bits) | Type (lower 4 bits)
	h.Version = (buf[0] >> 4) & 0xF
	h.Type = buf[0] & 0xF

	// Bytes 1-2: PeerID (16 bits, big endian)
	h.PeerID = binary.BigEndian.Uint16(buf[1:3])

	// Byte 3: Flags (8 bits)
	h.Flags = buf[3]

	return h, nil
}

// FECHeader represents the FEC (Forward Error Correction) header (4 bytes)
// Layout: GroupID (16 bits) | ShardIdx (8 bits) | ShardCount (8 bits)
type FECHeader struct {
	GroupID    uint16 // 16 bits - FEC group identifier
	ShardIdx   uint8  // 8 bits - Index of this shard in the group
	ShardCount uint8  // 8 bits - Total number of shards in the group
}

// EncodeFECHeader encodes a FECHeader into a 4-byte buffer
// Returns error if the buffer is too small
func EncodeFECHeader(h *FECHeader, buf []byte) error {
	if len(buf) < FECHeaderSize {
		return fmt.Errorf("buffer too small: need %d bytes, got %d", FECHeaderSize, len(buf))
	}

	// Bytes 0-1: GroupID (16 bits, big endian)
	binary.BigEndian.PutUint16(buf[0:2], h.GroupID)

	// Byte 2: ShardIdx (8 bits)
	buf[2] = h.ShardIdx

	// Byte 3: ShardCount (8 bits)
	buf[3] = h.ShardCount

	return nil
}

// DecodeFECHeader decodes a FECHeader from a 4-byte buffer
// Returns error if the buffer is too small
func DecodeFECHeader(buf []byte) (*FECHeader, error) {
	if len(buf) < FECHeaderSize {
		return nil, fmt.Errorf("buffer too small: need %d bytes, got %d", FECHeaderSize, len(buf))
	}

	h := &FECHeader{}

	// Bytes 0-1: GroupID (16 bits, big endian)
	h.GroupID = binary.BigEndian.Uint16(buf[0:2])

	// Byte 2: ShardIdx (8 bits)
	h.ShardIdx = buf[2]

	// Byte 3: ShardCount (8 bits)
	h.ShardCount = buf[3]

	return h, nil
}

// SegHeader represents the segmentation header (4 bytes)
// Layout: PacketID (16 bits) | FragIdx (8 bits) | FragCount (8 bits)
type SegHeader struct {
	PacketID  uint16 // 16 bits - Unique packet identifier
	FragIdx   uint8  // 8 bits - Index of this fragment
	FragCount uint8  // 8 bits - Total number of fragments
}

// EncodeSegHeader encodes a SegHeader into a 4-byte buffer
// Returns error if the buffer is too small
func EncodeSegHeader(h *SegHeader, buf []byte) error {
	if len(buf) < SegHeaderSize {
		return fmt.Errorf("buffer too small: need %d bytes, got %d", SegHeaderSize, len(buf))
	}

	// Bytes 0-1: PacketID (16 bits, big endian)
	binary.BigEndian.PutUint16(buf[0:2], h.PacketID)

	// Byte 2: FragIdx (8 bits)
	buf[2] = h.FragIdx

	// Byte 3: FragCount (8 bits)
	buf[3] = h.FragCount

	return nil
}

// DecodeSegHeader decodes a SegHeader from a 4-byte buffer
// Returns error if the buffer is too small
func DecodeSegHeader(buf []byte) (*SegHeader, error) {
	if len(buf) < SegHeaderSize {
		return nil, fmt.Errorf("buffer too small: need %d bytes, got %d", SegHeaderSize, len(buf))
	}

	h := &SegHeader{}

	// Bytes 0-1: PacketID (16 bits, big endian)
	h.PacketID = binary.BigEndian.Uint16(buf[0:2])

	// Byte 2: FragIdx (8 bits)
	h.FragIdx = buf[2]

	// Byte 3: FragCount (8 bits)
	h.FragCount = buf[3]

	return h, nil
}
