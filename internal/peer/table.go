package peer

import (
	"fmt"
	"net/netip"
	"sync"
)

// PeerTable manages peer lookups by ID, endpoint address, and tunnel IP
type PeerTable struct {
	mu     sync.RWMutex
	byID   map[uint16]*Peer          // Fast lookup by peer ID
	byAddr map[netip.AddrPort]*Peer  // Fast-path cache for endpoint roaming
	byIP   map[netip.Addr]*Peer      // Routing for /32 tunnel addresses
}

// NewPeerTable creates a new empty peer table
func NewPeerTable() *PeerTable {
	return &PeerTable{
		byID:   make(map[uint16]*Peer),
		byAddr: make(map[netip.AddrPort]*Peer),
		byIP:   make(map[netip.Addr]*Peer),
	}
}

// AddPeer adds a new peer to the table
// Returns error if a peer with the same ID already exists
func (t *PeerTable) AddPeer(peer *Peer) error {
	if peer == nil {
		return fmt.Errorf("cannot add nil peer")
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Check for ID conflicts
	if existing, exists := t.byID[peer.ID]; exists {
		return fmt.Errorf("peer ID %d already exists (name: %s)", peer.ID, existing.Name)
	}

	// Add to ID map
	t.byID[peer.ID] = peer

	// Add to IP map if tunnel IP is valid
	if peer.TunnelIP.IsValid() {
		t.byIP[peer.TunnelIP] = peer
	}

	// Note: byAddr is populated lazily via UpdateEndpoint when endpoint is known

	return nil
}

// RemovePeer removes a peer from the table
func (t *PeerTable) RemovePeer(peer *Peer) {
	if peer == nil {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Remove from all maps
	delete(t.byID, peer.ID)

	if peer.TunnelIP.IsValid() {
		delete(t.byIP, peer.TunnelIP)
	}

	// Remove from address map
	endpoint := peer.GetEndpoint()
	if endpoint.IsValid() {
		delete(t.byAddr, endpoint)
	}
}

// LookupByID returns the peer with the given ID, or nil if not found
func (t *PeerTable) LookupByID(id uint16) *Peer {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.byID[id]
}

// LookupByAddr returns the peer currently associated with the given endpoint address
// This is a fast-path cache that's updated via UpdateEndpoint
func (t *PeerTable) LookupByAddr(addr netip.AddrPort) *Peer {
	if !addr.IsValid() {
		return nil
	}

	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.byAddr[addr]
}

// LookupByDstIP returns the peer that owns the given tunnel IP
// This is used for routing outbound packets to the correct peer
func (t *PeerTable) LookupByDstIP(dst netip.Addr) *Peer {
	if !dst.IsValid() {
		return nil
	}

	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.byIP[dst]
}

// UpdateEndpoint atomically updates a peer's endpoint address
// This also updates the byAddr cache for fast reverse lookups
func (t *PeerTable) UpdateEndpoint(peer *Peer, newAddr netip.AddrPort) {
	if peer == nil || !newAddr.IsValid() {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Remove old address mapping
	oldAddr := peer.GetEndpoint()
	if oldAddr.IsValid() && t.byAddr[oldAddr] == peer {
		delete(t.byAddr, oldAddr)
	}

	// Update peer's endpoint
	peer.SetEndpoint(newAddr)

	// Add new address mapping
	t.byAddr[newAddr] = peer
}

// GetAllPeers returns a slice of all peers in the table
// The returned slice is a snapshot; modifications don't affect the table
func (t *PeerTable) GetAllPeers() []*Peer {
	t.mu.RLock()
	defer t.mu.RUnlock()

	peers := make([]*Peer, 0, len(t.byID))
	for _, peer := range t.byID {
		peers = append(peers, peer)
	}
	return peers
}

// Count returns the number of peers in the table
func (t *PeerTable) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.byID)
}
