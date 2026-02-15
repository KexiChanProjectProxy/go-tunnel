package tunnel

import (
	"sync"
	"sync/atomic"
	"time"
)

// Stats holds tunnel statistics with atomic counters for thread-safe updates
type Stats struct {
	// Packet counters
	PacketsSent   atomic.Uint64
	PacketsRecv   atomic.Uint64
	BytesSent     atomic.Uint64
	BytesRecv     atomic.Uint64
	PacketsDropped atomic.Uint64

	// FEC statistics
	FECRecovered atomic.Uint64

	// Session statistics
	HandshakesCompleted atomic.Uint64
	RekeysCompleted     atomic.Uint64

	// Timing statistics
	startTime time.Time
}

// NewStats creates a new Stats instance
func NewStats() *Stats {
	return &Stats{
		startTime: time.Now(),
	}
}

// Snapshot returns a point-in-time snapshot of all statistics
type StatsSnapshot struct {
	PacketsSent         uint64
	PacketsRecv         uint64
	BytesSent           uint64
	BytesRecv           uint64
	PacketsDropped      uint64
	FECRecovered        uint64
	HandshakesCompleted uint64
	RekeysCompleted     uint64
	Uptime              time.Duration
}

// GetSnapshot returns a snapshot of current statistics
func (s *Stats) GetSnapshot() StatsSnapshot {
	return StatsSnapshot{
		PacketsSent:         s.PacketsSent.Load(),
		PacketsRecv:         s.PacketsRecv.Load(),
		BytesSent:           s.BytesSent.Load(),
		BytesRecv:           s.BytesRecv.Load(),
		PacketsDropped:      s.PacketsDropped.Load(),
		FECRecovered:        s.FECRecovered.Load(),
		HandshakesCompleted: s.HandshakesCompleted.Load(),
		RekeysCompleted:     s.RekeysCompleted.Load(),
		Uptime:              time.Since(s.startTime),
	}
}

// RecordPacketSent increments sent packet counters
func (s *Stats) RecordPacketSent(bytes uint64) {
	s.PacketsSent.Add(1)
	s.BytesSent.Add(bytes)
}

// RecordPacketRecv increments received packet counters
func (s *Stats) RecordPacketRecv(bytes uint64) {
	s.PacketsRecv.Add(1)
	s.BytesRecv.Add(bytes)
}

// RecordPacketDrop increments dropped packet counter
func (s *Stats) RecordPacketDrop() {
	s.PacketsDropped.Add(1)
}

// RecordFECRecovery increments FEC recovery counter
func (s *Stats) RecordFECRecovery() {
	s.FECRecovered.Add(1)
}

// RecordHandshake increments handshake completion counter
func (s *Stats) RecordHandshake() {
	s.HandshakesCompleted.Add(1)
}

// RecordRekey increments rekey completion counter
func (s *Stats) RecordRekey() {
	s.RekeysCompleted.Add(1)
}

// Reset resets all counters (useful for testing)
func (s *Stats) Reset() {
	s.PacketsSent.Store(0)
	s.PacketsRecv.Store(0)
	s.BytesSent.Store(0)
	s.BytesRecv.Store(0)
	s.PacketsDropped.Store(0)
	s.FECRecovered.Store(0)
	s.HandshakesCompleted.Store(0)
	s.RekeysCompleted.Store(0)
	s.startTime = time.Now()
}

// PeerStats holds per-peer statistics
type PeerStats struct {
	PeerID   uint16
	PeerName string
	Stats    *Stats
}

// StatsManager manages global and per-peer statistics
type StatsManager struct {
	mu        sync.RWMutex
	global    *Stats
	peerStats map[uint16]*PeerStats
}

// NewStatsManager creates a new statistics manager
func NewStatsManager() *StatsManager {
	return &StatsManager{
		global:    NewStats(),
		peerStats: make(map[uint16]*PeerStats),
	}
}

// GetGlobalStats returns the global statistics
func (sm *StatsManager) GetGlobalStats() *Stats {
	return sm.global
}

// GetPeerStats returns statistics for a specific peer
func (sm *StatsManager) GetPeerStats(peerID uint16) *PeerStats {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.peerStats[peerID]
}

// GetAllPeerStats returns a snapshot of all peer statistics
func (sm *StatsManager) GetAllPeerStats() []PeerStats {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	result := make([]PeerStats, 0, len(sm.peerStats))
	for _, ps := range sm.peerStats {
		result = append(result, *ps)
	}
	return result
}

// RegisterPeer creates statistics tracking for a new peer
func (sm *StatsManager) RegisterPeer(peerID uint16, peerName string) *Stats {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	ps := &PeerStats{
		PeerID:   peerID,
		PeerName: peerName,
		Stats:    NewStats(),
	}
	sm.peerStats[peerID] = ps
	return ps.Stats
}

// UnregisterPeer removes statistics tracking for a peer
func (sm *StatsManager) UnregisterPeer(peerID uint16) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.peerStats, peerID)
}

// GetGlobalSnapshot returns a snapshot of global statistics
func (sm *StatsManager) GetGlobalSnapshot() StatsSnapshot {
	return sm.global.GetSnapshot()
}
