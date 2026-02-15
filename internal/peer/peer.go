package peer

import (
	"net/netip"
	"sync"
	"time"
)

// PeerState represents the lifecycle state of a peer connection
type PeerState int

const (
	StateNew         PeerState = iota // Peer created, not yet handshaken
	StateHandshake                    // Handshake in progress
	StateEstablished                  // Handshake complete, ready for data
	StateExpired                      // Session expired, needs re-handshake
)

// String returns the string representation of a PeerState
func (s PeerState) String() string {
	switch s {
	case StateNew:
		return "New"
	case StateHandshake:
		return "Handshake"
	case StateEstablished:
		return "Established"
	case StateExpired:
		return "Expired"
	default:
		return "Unknown"
	}
}

// Peer represents a tunnel peer with both static configuration and dynamic state
type Peer struct {
	// Static configuration (immutable after creation)
	ID        uint16         // Short ID for packet headers (0-65535)
	Name      string         // Human-readable identifier
	PSK       [32]byte       // Per-peer pre-shared key
	TunnelIP  netip.Addr     // Assigned tunnel IP (e.g., 10.0.0.2)
	AllowedIPs []netip.Prefix // What IPs this peer can send/receive

	// Mutable state (protected by mutex)
	mu        sync.RWMutex
	state     PeerState
	endpoint  netip.AddrPort // Last known UDP address
	lastRecv  time.Time      // Last successful packet receive
	lastSend  time.Time      // Last packet sent
	keepalive time.Duration  // Keepalive interval

	// Crypto/FEC/Reassembly state (per-peer for server, may be nil for client)
	CryptoState     *PeerCryptoState     // AEAD ciphers, counters, replay filter, session keys
	FECState        *PeerFECState        // FEC encoder/decoder
	ReassemblyState *PeerReassemblyState // Packet reassembly buffers
}

// GetState returns the current peer state (thread-safe)
func (p *Peer) GetState() PeerState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.state
}

// SetState updates the peer state (thread-safe)
func (p *Peer) SetState(state PeerState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state = state
}

// GetEndpoint returns the current endpoint address (thread-safe)
func (p *Peer) GetEndpoint() netip.AddrPort {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.endpoint
}

// SetEndpoint updates the endpoint address (thread-safe)
func (p *Peer) SetEndpoint(addr netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.endpoint = addr
}

// GetLastRecv returns the last receive timestamp (thread-safe)
func (p *Peer) GetLastRecv() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lastRecv
}

// SetLastRecv updates the last receive timestamp (thread-safe)
func (p *Peer) SetLastRecv(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastRecv = t
}

// GetLastSend returns the last send timestamp (thread-safe)
func (p *Peer) GetLastSend() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lastSend
}

// SetLastSend updates the last send timestamp (thread-safe)
func (p *Peer) SetLastSend(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastSend = t
}

// GetKeepalive returns the keepalive interval (thread-safe)
func (p *Peer) GetKeepalive() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.keepalive
}

// SetKeepalive updates the keepalive interval (thread-safe)
func (p *Peer) SetKeepalive(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keepalive = d
}

// UpdateActivity updates both lastRecv and lastSend to current time (thread-safe)
func (p *Peer) UpdateActivity() {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastRecv = now
	p.lastSend = now
}

// IsAllowedIP checks if the given IP is in this peer's AllowedIPs list
func (p *Peer) IsAllowedIP(ip netip.Addr) bool {
	for _, prefix := range p.AllowedIPs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
