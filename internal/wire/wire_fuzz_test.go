package wire

import (
	"testing"
)

func FuzzDecodeTunnelHeader(f *testing.F) {
	// Seed with valid inputs
	validHeader := make([]byte, 4)
	validHeader[0] = (1 << 4) | 1 // Version 1, Type 1
	validHeader[1] = 0x00
	validHeader[2] = 0x01 // PeerID = 1
	validHeader[3] = 0x00 // Flags = 0
	f.Add(validHeader)

	// Seed with edge cases
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x11, 0x22, 0x33, 0x44})

	f.Fuzz(func(t *testing.T, data []byte) {
		// Should not panic on any input
		header, err := DecodeTunnelHeader(data)
		
		if len(data) < TunnelHeaderSize {
			if err == nil {
				t.Error("Expected error for short input")
			}
			return
		}

		if err != nil {
			return
		}

		// Validate decoded values are within expected ranges
		if header.Version > 0xF {
			t.Errorf("Version out of range: %d", header.Version)
		}
		if header.Type > 0xF {
			t.Errorf("Type out of range: %d", header.Type)
		}
	})
}

func FuzzDecodeFECHeader(f *testing.F) {
	// Seed with valid inputs
	validHeader := make([]byte, 4)
	validHeader[0] = 0x00
	validHeader[1] = 0x01 // GroupID = 1
	validHeader[2] = 0x00 // ShardIdx = 0
	validHeader[3] = 0x06 // ShardCount = 6
	f.Add(validHeader)

	// Edge cases
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		header, err := DecodeFECHeader(data)

		if len(data) < FECHeaderSize {
			if err == nil {
				t.Error("Expected error for short input")
			}
			return
		}

		if err != nil {
			return
		}

		// Decoder doesn't validate constraints, so we don't either
		// Just verify it doesn't panic
		_ = header
	})
}

func FuzzDecodeSegHeader(f *testing.F) {
	// Seed with valid inputs
	validHeader := make([]byte, 4)
	validHeader[0] = 0x00
	validHeader[1] = 0x01 // PacketID = 1
	validHeader[2] = 0x00 // FragIdx = 0
	validHeader[3] = 0x03 // FragCount = 3
	f.Add(validHeader)

	// Edge cases
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		header, err := DecodeSegHeader(data)

		if len(data) < SegHeaderSize {
			if err == nil {
				t.Error("Expected error for short input")
			}
			return
		}

		if err != nil {
			return
		}

		// Decoder doesn't validate constraints, so we don't either
		// Just verify it doesn't panic
		_ = header
	})
}

func FuzzEncodeTunnelHeaderRoundtrip(f *testing.F) {
	// Seed corpus
	f.Add(byte(1), byte(1), uint16(0), byte(0))
	f.Add(byte(15), byte(15), uint16(65535), byte(255))
	
	f.Fuzz(func(t *testing.T, version, typ byte, peerID uint16, flags byte) {
		// Limit to valid ranges
		version = version & 0xF
		typ = typ & 0xF
		
		header := &TunnelHeader{
			Version: version,
			Type:    typ,
			PeerID:  peerID,
			Flags:   flags,
		}
		
		buf := make([]byte, TunnelHeaderSize)
		err := EncodeTunnelHeader(header, buf)
		if err != nil {
			t.Fatal(err)
		}
		
		decoded, err := DecodeTunnelHeader(buf)
		if err != nil {
			t.Fatal(err)
		}
		
		if decoded.Version != header.Version {
			t.Errorf("Version mismatch: got %d, want %d", decoded.Version, header.Version)
		}
		if decoded.Type != header.Type {
			t.Errorf("Type mismatch: got %d, want %d", decoded.Type, header.Type)
		}
		if decoded.PeerID != header.PeerID {
			t.Errorf("PeerID mismatch: got %d, want %d", decoded.PeerID, header.PeerID)
		}
		if decoded.Flags != header.Flags {
			t.Errorf("Flags mismatch: got %d, want %d", decoded.Flags, header.Flags)
		}
	})
}
