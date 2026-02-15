package tunnel

import (
	"testing"
	"time"
)

func TestStats_RecordPacketSent(t *testing.T) {
	s := NewStats()

	s.RecordPacketSent(100)
	s.RecordPacketSent(200)

	snapshot := s.GetSnapshot()
	if snapshot.PacketsSent != 2 {
		t.Errorf("Expected PacketsSent=2, got %d", snapshot.PacketsSent)
	}
	if snapshot.BytesSent != 300 {
		t.Errorf("Expected BytesSent=300, got %d", snapshot.BytesSent)
	}
}

func TestStats_RecordPacketRecv(t *testing.T) {
	s := NewStats()

	s.RecordPacketRecv(150)
	s.RecordPacketRecv(250)
	s.RecordPacketRecv(100)

	snapshot := s.GetSnapshot()
	if snapshot.PacketsRecv != 3 {
		t.Errorf("Expected PacketsRecv=3, got %d", snapshot.PacketsRecv)
	}
	if snapshot.BytesRecv != 500 {
		t.Errorf("Expected BytesRecv=500, got %d", snapshot.BytesRecv)
	}
}

func TestStats_RecordPacketDrop(t *testing.T) {
	s := NewStats()

	s.RecordPacketDrop()
	s.RecordPacketDrop()

	snapshot := s.GetSnapshot()
	if snapshot.PacketsDropped != 2 {
		t.Errorf("Expected PacketsDropped=2, got %d", snapshot.PacketsDropped)
	}
}

func TestStats_RecordFECRecovery(t *testing.T) {
	s := NewStats()

	s.RecordFECRecovery()
	s.RecordFECRecovery()
	s.RecordFECRecovery()

	snapshot := s.GetSnapshot()
	if snapshot.FECRecovered != 3 {
		t.Errorf("Expected FECRecovered=3, got %d", snapshot.FECRecovered)
	}
}

func TestStats_RecordHandshake(t *testing.T) {
	s := NewStats()

	s.RecordHandshake()

	snapshot := s.GetSnapshot()
	if snapshot.HandshakesCompleted != 1 {
		t.Errorf("Expected HandshakesCompleted=1, got %d", snapshot.HandshakesCompleted)
	}
}

func TestStats_RecordRekey(t *testing.T) {
	s := NewStats()

	s.RecordRekey()
	s.RecordRekey()

	snapshot := s.GetSnapshot()
	if snapshot.RekeysCompleted != 2 {
		t.Errorf("Expected RekeysCompleted=2, got %d", snapshot.RekeysCompleted)
	}
}

func TestStats_Reset(t *testing.T) {
	s := NewStats()

	s.RecordPacketSent(100)
	s.RecordPacketRecv(200)
	s.RecordPacketDrop()
	s.RecordFECRecovery()
	s.RecordHandshake()
	s.RecordRekey()

	s.Reset()

	snapshot := s.GetSnapshot()
	if snapshot.PacketsSent != 0 {
		t.Errorf("Expected PacketsSent=0 after reset, got %d", snapshot.PacketsSent)
	}
	if snapshot.BytesSent != 0 {
		t.Errorf("Expected BytesSent=0 after reset, got %d", snapshot.BytesSent)
	}
	if snapshot.PacketsRecv != 0 {
		t.Errorf("Expected PacketsRecv=0 after reset, got %d", snapshot.PacketsRecv)
	}
	if snapshot.PacketsDropped != 0 {
		t.Errorf("Expected PacketsDropped=0 after reset, got %d", snapshot.PacketsDropped)
	}
}

func TestStats_Uptime(t *testing.T) {
	s := NewStats()

	time.Sleep(10 * time.Millisecond)

	snapshot := s.GetSnapshot()
	if snapshot.Uptime < 10*time.Millisecond {
		t.Errorf("Expected Uptime >= 10ms, got %v", snapshot.Uptime)
	}
}

func TestStatsManager_RegisterPeer(t *testing.T) {
	sm := NewStatsManager()

	peerStats := sm.RegisterPeer(1, "peer1")
	if peerStats == nil {
		t.Fatal("Expected non-nil peer stats")
	}

	retrieved := sm.GetPeerStats(1)
	if retrieved == nil {
		t.Fatal("Expected to retrieve registered peer stats")
	}
	if retrieved.PeerID != 1 {
		t.Errorf("Expected PeerID=1, got %d", retrieved.PeerID)
	}
	if retrieved.PeerName != "peer1" {
		t.Errorf("Expected PeerName='peer1', got '%s'", retrieved.PeerName)
	}
}

func TestStatsManager_UnregisterPeer(t *testing.T) {
	sm := NewStatsManager()

	sm.RegisterPeer(1, "peer1")
	sm.UnregisterPeer(1)

	retrieved := sm.GetPeerStats(1)
	if retrieved != nil {
		t.Error("Expected nil after unregistering peer")
	}
}

func TestStatsManager_GetAllPeerStats(t *testing.T) {
	sm := NewStatsManager()

	sm.RegisterPeer(1, "peer1")
	sm.RegisterPeer(2, "peer2")
	sm.RegisterPeer(3, "peer3")

	allStats := sm.GetAllPeerStats()
	if len(allStats) != 3 {
		t.Errorf("Expected 3 peer stats, got %d", len(allStats))
	}
}

func TestStatsManager_GlobalStats(t *testing.T) {
	sm := NewStatsManager()

	global := sm.GetGlobalStats()
	global.RecordPacketSent(100)
	global.RecordPacketRecv(200)

	snapshot := sm.GetGlobalSnapshot()
	if snapshot.PacketsSent != 1 {
		t.Errorf("Expected PacketsSent=1, got %d", snapshot.PacketsSent)
	}
	if snapshot.BytesSent != 100 {
		t.Errorf("Expected BytesSent=100, got %d", snapshot.BytesSent)
	}
	if snapshot.PacketsRecv != 1 {
		t.Errorf("Expected PacketsRecv=1, got %d", snapshot.PacketsRecv)
	}
}

func TestStats_Concurrent(t *testing.T) {
	s := NewStats()

	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				s.RecordPacketSent(10)
				s.RecordPacketRecv(20)
				s.RecordPacketDrop()
			}
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		<-done
	}

	snapshot := s.GetSnapshot()
	if snapshot.PacketsSent != 1000 {
		t.Errorf("Expected PacketsSent=1000, got %d", snapshot.PacketsSent)
	}
	if snapshot.BytesSent != 10000 {
		t.Errorf("Expected BytesSent=10000, got %d", snapshot.BytesSent)
	}
	if snapshot.PacketsRecv != 1000 {
		t.Errorf("Expected PacketsRecv=1000, got %d", snapshot.PacketsRecv)
	}
	if snapshot.PacketsDropped != 1000 {
		t.Errorf("Expected PacketsDropped=1000, got %d", snapshot.PacketsDropped)
	}
}
