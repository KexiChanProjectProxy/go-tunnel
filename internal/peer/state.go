package peer

import (
	"sync"

	"go-tunnel/internal/crypto"
	"go-tunnel/internal/fec"
	"go-tunnel/internal/segment"
)

// PeerCryptoState holds all cryptographic state for a peer connection
type PeerCryptoState struct {
	SendCipher   *crypto.AEADCipher    // Cipher for outbound packets
	RecvCipher   *crypto.AEADCipher    // Cipher for inbound packets
	SendCounter  uint64                // Outbound packet counter
	RecvCounter  uint64                // Inbound packet counter (for tracking)
	CounterMu    sync.Mutex            // Protects counter increments
	ReplayFilter *crypto.ReplayFilter  // Anti-replay protection for received packets
	SessionKeys  *SessionKeys          // Manages key rotation and rekey state
	AuthKey      [32]byte              // HMAC key for rekey messages
}

// PeerFECState holds Forward Error Correction state for a peer
type PeerFECState struct {
	Encoder *fec.Encoder // FEC encoder for outbound packets
	Decoder *fec.Decoder // FEC decoder for inbound packets
}

// PeerReassemblyState holds packet reassembly state for a peer
type PeerReassemblyState struct {
	Table *segment.ReassemblyTable // Tracks fragmented packets being reassembled
}
