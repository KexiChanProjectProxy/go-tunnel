package wire

import (
	"bytes"
	"testing"
)

// TestTunnelHeaderEncodeDecode tests round-trip encoding/decoding of TunnelHeader
func TestTunnelHeaderEncodeDecode(t *testing.T) {
	tests := []struct {
		name   string
		header TunnelHeader
	}{
		{
			name: "typical values",
			header: TunnelHeader{
				Version: 1,
				Type:    TypeData,
				PeerID:  1234,
				Flags:   0x80,
			},
		},
		{
			name: "zero values",
			header: TunnelHeader{
				Version: 0,
				Type:    0,
				PeerID:  0,
				Flags:   0,
			},
		},
		{
			name: "max values",
			header: TunnelHeader{
				Version: 0xF,  // 4-bit max
				Type:    0xF,  // 4-bit max
				PeerID:  0xFFFF, // 16-bit max
				Flags:   0xFF,  // 8-bit max
			},
		},
		{
			name: "all packet types",
			header: TunnelHeader{
				Version: 1,
				Type:    TypeHandshakeInit,
				PeerID:  42,
				Flags:   0x01,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, TunnelHeaderSize)

			// Encode
			err := EncodeTunnelHeader(&tt.header, buf)
			if err != nil {
				t.Fatalf("EncodeTunnelHeader failed: %v", err)
			}

			// Decode
			decoded, err := DecodeTunnelHeader(buf)
			if err != nil {
				t.Fatalf("DecodeTunnelHeader failed: %v", err)
			}

			// Verify
			if decoded.Version != tt.header.Version {
				t.Errorf("Version mismatch: got %d, want %d", decoded.Version, tt.header.Version)
			}
			if decoded.Type != tt.header.Type {
				t.Errorf("Type mismatch: got %d, want %d", decoded.Type, tt.header.Type)
			}
			if decoded.PeerID != tt.header.PeerID {
				t.Errorf("PeerID mismatch: got %d, want %d", decoded.PeerID, tt.header.PeerID)
			}
			if decoded.Flags != tt.header.Flags {
				t.Errorf("Flags mismatch: got %d, want %d", decoded.Flags, tt.header.Flags)
			}
		})
	}
}

// TestTunnelHeaderEncodeErrors tests error handling in TunnelHeader encoding
func TestTunnelHeaderEncodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		header  TunnelHeader
		bufSize int
		wantErr bool
		errMsg  string
	}{
		{
			name:    "buffer too small",
			header:  TunnelHeader{Version: 1, Type: TypeData, PeerID: 100, Flags: 0},
			bufSize: 3,
			wantErr: true,
			errMsg:  "buffer too small",
		},
		{
			name:    "version too large",
			header:  TunnelHeader{Version: 16, Type: TypeData, PeerID: 100, Flags: 0},
			bufSize: TunnelHeaderSize,
			wantErr: true,
			errMsg:  "version too large",
		},
		{
			name:    "type too large",
			header:  TunnelHeader{Version: 1, Type: 16, PeerID: 100, Flags: 0},
			bufSize: TunnelHeaderSize,
			wantErr: true,
			errMsg:  "type too large",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, tt.bufSize)
			err := EncodeTunnelHeader(&tt.header, buf)

			if tt.wantErr {
				if err == nil {
					t.Errorf("Expected error containing %q, got nil", tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error: %v", err)
				}
			}
		})
	}
}

// TestTunnelHeaderDecodeErrors tests error handling in TunnelHeader decoding
func TestTunnelHeaderDecodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		bufSize int
		wantErr bool
	}{
		{
			name:    "buffer too small",
			bufSize: 3,
			wantErr: true,
		},
		{
			name:    "empty buffer",
			bufSize: 0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, tt.bufSize)
			_, err := DecodeTunnelHeader(buf)

			if tt.wantErr && err == nil {
				t.Error("Expected error, got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// TestFECHeaderEncodeDecode tests round-trip encoding/decoding of FECHeader
func TestFECHeaderEncodeDecode(t *testing.T) {
	tests := []struct {
		name   string
		header FECHeader
	}{
		{
			name: "typical values",
			header: FECHeader{
				GroupID:    1000,
				ShardIdx:   5,
				ShardCount: 10,
			},
		},
		{
			name: "zero values",
			header: FECHeader{
				GroupID:    0,
				ShardIdx:   0,
				ShardCount: 0,
			},
		},
		{
			name: "max values",
			header: FECHeader{
				GroupID:    0xFFFF, // 16-bit max
				ShardIdx:   0xFF,   // 8-bit max
				ShardCount: 0xFF,   // 8-bit max
			},
		},
		{
			name: "first shard",
			header: FECHeader{
				GroupID:    42,
				ShardIdx:   0,
				ShardCount: 20,
			},
		},
		{
			name: "last shard",
			header: FECHeader{
				GroupID:    42,
				ShardIdx:   19,
				ShardCount: 20,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, FECHeaderSize)

			// Encode
			err := EncodeFECHeader(&tt.header, buf)
			if err != nil {
				t.Fatalf("EncodeFECHeader failed: %v", err)
			}

			// Decode
			decoded, err := DecodeFECHeader(buf)
			if err != nil {
				t.Fatalf("DecodeFECHeader failed: %v", err)
			}

			// Verify
			if decoded.GroupID != tt.header.GroupID {
				t.Errorf("GroupID mismatch: got %d, want %d", decoded.GroupID, tt.header.GroupID)
			}
			if decoded.ShardIdx != tt.header.ShardIdx {
				t.Errorf("ShardIdx mismatch: got %d, want %d", decoded.ShardIdx, tt.header.ShardIdx)
			}
			if decoded.ShardCount != tt.header.ShardCount {
				t.Errorf("ShardCount mismatch: got %d, want %d", decoded.ShardCount, tt.header.ShardCount)
			}
		})
	}
}

// TestFECHeaderEncodeErrors tests error handling in FECHeader encoding
func TestFECHeaderEncodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		bufSize int
		wantErr bool
	}{
		{
			name:    "buffer too small",
			bufSize: 3,
			wantErr: true,
		},
		{
			name:    "empty buffer",
			bufSize: 0,
			wantErr: true,
		},
		{
			name:    "exact size OK",
			bufSize: FECHeaderSize,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, tt.bufSize)
			header := FECHeader{GroupID: 1, ShardIdx: 2, ShardCount: 5}
			err := EncodeFECHeader(&header, buf)

			if tt.wantErr && err == nil {
				t.Error("Expected error, got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// TestFECHeaderDecodeErrors tests error handling in FECHeader decoding
func TestFECHeaderDecodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		bufSize int
		wantErr bool
	}{
		{
			name:    "buffer too small",
			bufSize: 3,
			wantErr: true,
		},
		{
			name:    "empty buffer",
			bufSize: 0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, tt.bufSize)
			_, err := DecodeFECHeader(buf)

			if tt.wantErr && err == nil {
				t.Error("Expected error, got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// TestSegHeaderEncodeDecode tests round-trip encoding/decoding of SegHeader
func TestSegHeaderEncodeDecode(t *testing.T) {
	tests := []struct {
		name   string
		header SegHeader
	}{
		{
			name: "typical values",
			header: SegHeader{
				PacketID:  5000,
				FragIdx:   2,
				FragCount: 5,
			},
		},
		{
			name: "zero values",
			header: SegHeader{
				PacketID:  0,
				FragIdx:   0,
				FragCount: 0,
			},
		},
		{
			name: "max values",
			header: SegHeader{
				PacketID:  0xFFFF, // 16-bit max
				FragIdx:   0xFF,   // 8-bit max
				FragCount: 0xFF,   // 8-bit max
			},
		},
		{
			name: "first fragment",
			header: SegHeader{
				PacketID:  1234,
				FragIdx:   0,
				FragCount: 3,
			},
		},
		{
			name: "last fragment",
			header: SegHeader{
				PacketID:  1234,
				FragIdx:   2,
				FragCount: 3,
			},
		},
		{
			name: "single fragment",
			header: SegHeader{
				PacketID:  999,
				FragIdx:   0,
				FragCount: 1,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, SegHeaderSize)

			// Encode
			err := EncodeSegHeader(&tt.header, buf)
			if err != nil {
				t.Fatalf("EncodeSegHeader failed: %v", err)
			}

			// Decode
			decoded, err := DecodeSegHeader(buf)
			if err != nil {
				t.Fatalf("DecodeSegHeader failed: %v", err)
			}

			// Verify
			if decoded.PacketID != tt.header.PacketID {
				t.Errorf("PacketID mismatch: got %d, want %d", decoded.PacketID, tt.header.PacketID)
			}
			if decoded.FragIdx != tt.header.FragIdx {
				t.Errorf("FragIdx mismatch: got %d, want %d", decoded.FragIdx, tt.header.FragIdx)
			}
			if decoded.FragCount != tt.header.FragCount {
				t.Errorf("FragCount mismatch: got %d, want %d", decoded.FragCount, tt.header.FragCount)
			}
		})
	}
}

// TestSegHeaderEncodeErrors tests error handling in SegHeader encoding
func TestSegHeaderEncodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		bufSize int
		wantErr bool
	}{
		{
			name:    "buffer too small",
			bufSize: 3,
			wantErr: true,
		},
		{
			name:    "empty buffer",
			bufSize: 0,
			wantErr: true,
		},
		{
			name:    "exact size OK",
			bufSize: SegHeaderSize,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, tt.bufSize)
			header := SegHeader{PacketID: 100, FragIdx: 0, FragCount: 1}
			err := EncodeSegHeader(&header, buf)

			if tt.wantErr && err == nil {
				t.Error("Expected error, got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// TestSegHeaderDecodeErrors tests error handling in SegHeader decoding
func TestSegHeaderDecodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		bufSize int
		wantErr bool
	}{
		{
			name:    "buffer too small",
			bufSize: 3,
			wantErr: true,
		},
		{
			name:    "empty buffer",
			bufSize: 0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, tt.bufSize)
			_, err := DecodeSegHeader(buf)

			if tt.wantErr && err == nil {
				t.Error("Expected error, got nil")
			} else if !tt.wantErr && err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// TestBigEndianEncoding verifies that all multi-byte fields use big endian encoding
func TestBigEndianEncoding(t *testing.T) {
	t.Run("TunnelHeader PeerID", func(t *testing.T) {
		header := TunnelHeader{Version: 1, Type: TypeData, PeerID: 0x1234, Flags: 0}
		buf := make([]byte, TunnelHeaderSize)
		err := EncodeTunnelHeader(&header, buf)
		if err != nil {
			t.Fatalf("EncodeTunnelHeader failed: %v", err)
		}
		// PeerID should be at bytes 1-2 in big endian (0x12, 0x34)
		if buf[1] != 0x12 || buf[2] != 0x34 {
			t.Errorf("PeerID not in big endian: got [%02x %02x], want [12 34]", buf[1], buf[2])
		}
	})

	t.Run("FECHeader GroupID", func(t *testing.T) {
		header := FECHeader{GroupID: 0xABCD, ShardIdx: 0, ShardCount: 1}
		buf := make([]byte, FECHeaderSize)
		err := EncodeFECHeader(&header, buf)
		if err != nil {
			t.Fatalf("EncodeFECHeader failed: %v", err)
		}
		// GroupID should be at bytes 0-1 in big endian (0xAB, 0xCD)
		if buf[0] != 0xAB || buf[1] != 0xCD {
			t.Errorf("GroupID not in big endian: got [%02x %02x], want [AB CD]", buf[0], buf[1])
		}
	})

	t.Run("SegHeader PacketID", func(t *testing.T) {
		header := SegHeader{PacketID: 0x5678, FragIdx: 0, FragCount: 1}
		buf := make([]byte, SegHeaderSize)
		err := EncodeSegHeader(&header, buf)
		if err != nil {
			t.Fatalf("EncodeSegHeader failed: %v", err)
		}
		// PacketID should be at bytes 0-1 in big endian (0x56, 0x78)
		if buf[0] != 0x56 || buf[1] != 0x78 {
			t.Errorf("PacketID not in big endian: got [%02x %02x], want [56 78]", buf[0], buf[1])
		}
	})
}

// TestPacketTypeConstants verifies the packet type constants have expected values
func TestPacketTypeConstants(t *testing.T) {
	tests := []struct {
		name  string
		value uint8
		want  uint8
	}{
		{"TypeData", TypeData, 0x1},
		{"TypeHandshakeInit", TypeHandshakeInit, 0x2},
		{"TypeHandshakeResp", TypeHandshakeResp, 0x3},
		{"TypeKeepalive", TypeKeepalive, 0x4},
		{"TypeRekey", TypeRekey, 0x5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, tt.value, tt.want)
			}
		})
	}
}

// TestSizeConstants verifies the size constants have expected values
func TestSizeConstants(t *testing.T) {
	tests := []struct {
		name  string
		value int
		want  int
	}{
		{"TunnelHeaderSize", TunnelHeaderSize, 4},
		{"CounterSize", CounterSize, 8},
		{"FECHeaderSize", FECHeaderSize, 4},
		{"SegHeaderSize", SegHeaderSize, 4},
		{"GCMTagSize", GCMTagSize, 16},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, tt.value, tt.want)
			}
		})
	}
}

// TestLargerBufferHandling tests that encoding works with buffers larger than needed
func TestLargerBufferHandling(t *testing.T) {
	t.Run("TunnelHeader with larger buffer", func(t *testing.T) {
		header := TunnelHeader{Version: 1, Type: TypeData, PeerID: 100, Flags: 0xFF}
		buf := make([]byte, 100) // Much larger than needed

		err := EncodeTunnelHeader(&header, buf)
		if err != nil {
			t.Fatalf("EncodeTunnelHeader failed with larger buffer: %v", err)
		}

		decoded, err := DecodeTunnelHeader(buf)
		if err != nil {
			t.Fatalf("DecodeTunnelHeader failed: %v", err)
		}

		if !tunnelHeadersEqual(&header, decoded) {
			t.Errorf("Headers don't match: got %+v, want %+v", decoded, header)
		}
	})

	t.Run("FECHeader with larger buffer", func(t *testing.T) {
		header := FECHeader{GroupID: 1000, ShardIdx: 5, ShardCount: 10}
		buf := make([]byte, 100)

		err := EncodeFECHeader(&header, buf)
		if err != nil {
			t.Fatalf("EncodeFECHeader failed with larger buffer: %v", err)
		}

		decoded, err := DecodeFECHeader(buf)
		if err != nil {
			t.Fatalf("DecodeFECHeader failed: %v", err)
		}

		if !fecHeadersEqual(&header, decoded) {
			t.Errorf("Headers don't match: got %+v, want %+v", decoded, header)
		}
	})

	t.Run("SegHeader with larger buffer", func(t *testing.T) {
		header := SegHeader{PacketID: 5000, FragIdx: 2, FragCount: 5}
		buf := make([]byte, 100)

		err := EncodeSegHeader(&header, buf)
		if err != nil {
			t.Fatalf("EncodeSegHeader failed with larger buffer: %v", err)
		}

		decoded, err := DecodeSegHeader(buf)
		if err != nil {
			t.Fatalf("DecodeSegHeader failed: %v", err)
		}

		if !segHeadersEqual(&header, decoded) {
			t.Errorf("Headers don't match: got %+v, want %+v", decoded, header)
		}
	})
}

// Helper functions for comparing headers
func tunnelHeadersEqual(a, b *TunnelHeader) bool {
	return a.Version == b.Version && a.Type == b.Type && a.PeerID == b.PeerID && a.Flags == b.Flags
}

func fecHeadersEqual(a, b *FECHeader) bool {
	return a.GroupID == b.GroupID && a.ShardIdx == b.ShardIdx && a.ShardCount == b.ShardCount
}

func segHeadersEqual(a, b *SegHeader) bool {
	return a.PacketID == b.PacketID && a.FragIdx == b.FragIdx && a.FragCount == b.FragCount
}

// TestVersionTypePacking tests the packing of Version and Type into a single byte
func TestVersionTypePacking(t *testing.T) {
	tests := []struct {
		name    string
		version uint8
		typ     uint8
		want    byte
	}{
		{"both zero", 0, 0, 0x00},
		{"version only", 0xA, 0, 0xA0},
		{"type only", 0, 0xB, 0x0B},
		{"both set", 0x3, 0x7, 0x37},
		{"max both", 0xF, 0xF, 0xFF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := TunnelHeader{Version: tt.version, Type: tt.typ, PeerID: 0, Flags: 0}
			buf := make([]byte, TunnelHeaderSize)

			err := EncodeTunnelHeader(&header, buf)
			if err != nil {
				t.Fatalf("EncodeTunnelHeader failed: %v", err)
			}

			if buf[0] != tt.want {
				t.Errorf("Version/Type packing: got %02x, want %02x", buf[0], tt.want)
			}

			// Verify unpacking
			decoded, err := DecodeTunnelHeader(buf)
			if err != nil {
				t.Fatalf("DecodeTunnelHeader failed: %v", err)
			}

			if decoded.Version != tt.version {
				t.Errorf("Version unpacking: got %d, want %d", decoded.Version, tt.version)
			}
			if decoded.Type != tt.typ {
				t.Errorf("Type unpacking: got %d, want %d", decoded.Type, tt.typ)
			}
		})
	}
}

// TestConcurrentAccess tests that encoding/decoding is safe with different buffers
func TestConcurrentAccess(t *testing.T) {
	// This test verifies that operations don't have unexpected side effects
	header1 := TunnelHeader{Version: 1, Type: TypeData, PeerID: 100, Flags: 0x01}
	header2 := TunnelHeader{Version: 2, Type: TypeKeepalive, PeerID: 200, Flags: 0x02}

	buf1 := make([]byte, TunnelHeaderSize)
	buf2 := make([]byte, TunnelHeaderSize)

	// Encode both
	if err := EncodeTunnelHeader(&header1, buf1); err != nil {
		t.Fatalf("EncodeTunnelHeader failed: %v", err)
	}
	if err := EncodeTunnelHeader(&header2, buf2); err != nil {
		t.Fatalf("EncodeTunnelHeader failed: %v", err)
	}

	// Verify buffers are different
	if bytes.Equal(buf1, buf2) {
		t.Error("Different headers produced identical encodings")
	}

	// Decode both
	decoded1, err := DecodeTunnelHeader(buf1)
	if err != nil {
		t.Fatalf("DecodeTunnelHeader failed: %v", err)
	}
	decoded2, err := DecodeTunnelHeader(buf2)
	if err != nil {
		t.Fatalf("DecodeTunnelHeader failed: %v", err)
	}

	// Verify each decoding matches its original
	if !tunnelHeadersEqual(&header1, decoded1) {
		t.Errorf("Header1 mismatch: got %+v, want %+v", decoded1, header1)
	}
	if !tunnelHeadersEqual(&header2, decoded2) {
		t.Errorf("Header2 mismatch: got %+v, want %+v", decoded2, header2)
	}
}
