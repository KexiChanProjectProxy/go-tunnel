package tunnel

import (
	"testing"
	"time"

	"go-tunnel/internal/config"
)

// newTestServerConfig creates a test server configuration with the specified number of peers
func newTestServerConfig(peerCount int) *config.Config {
	cfg := &config.Config{
		Mode:              "server",
		ListenAddr:        "127.0.0.1:8080",
		TunAddr:           "10.0.0.1/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        true,
		FECDataShards:     4,
		FECParityShards:   2,
		KeepaliveInterval: 25 * time.Second,
		RekeyInterval:     2 * time.Hour,
		LogLevel:          "info",
		Peers:             make([]config.PeerConfig, 0, peerCount),
	}

	for i := 0; i < peerCount; i++ {
		peerCfg := config.PeerConfig{
			Name:       "client",
			PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
			TunnelIP:   "10.0.0.2",
			AllowedIPs: []string{"10.0.0.2/32"},
			Keepalive:  25,
		}
		cfg.Peers = append(cfg.Peers, peerCfg)
	}

	return cfg
}

// TestNewServer_ValidConfig tests server creation with valid configuration
func TestNewServer_ValidConfig(t *testing.T) {
	cfg := newTestServerConfig(1)

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer server.Stop()

	if server.peerTable == nil {
		t.Error("Expected peer table to be created")
	}

	peers := server.peerTable.GetAllPeers()
	if len(peers) != 1 {
		t.Errorf("Expected 1 peer, got %d", len(peers))
	}

	if server.tunDevice == nil {
		t.Error("Expected TUN device to be created")
	}

	if server.transport == nil {
		t.Error("Expected transport to be created")
	}

	if server.segmenter == nil {
		t.Error("Expected segmenter to be created")
	}

	if server.statsManager == nil {
		t.Error("Expected stats manager to be created")
	}

	if server.logger == nil {
		t.Error("Expected logger to be created")
	}
}

// TestNewServer_InvalidMode tests server creation fails with wrong mode
func TestNewServer_InvalidMode(t *testing.T) {
	cfg := newTestServerConfig(1)
	cfg.Mode = "client"

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Expected error for client mode")
	}
}

// TestNewServer_MissingListenAddr tests server creation fails without listen address
func TestNewServer_MissingListenAddr(t *testing.T) {
	cfg := newTestServerConfig(1)
	cfg.ListenAddr = ""

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Expected error for missing ListenAddr")
	}
}

// TestNewServer_NoPeers tests server creation fails with no peers
func TestNewServer_NoPeers(t *testing.T) {
	cfg := newTestServerConfig(0)

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Expected error for no peers")
	}
}

// TestNewServer_MultiplePeers tests server creation with multiple peers
func TestNewServer_MultiplePeers(t *testing.T) {
	cfg := &config.Config{
		Mode:              "server",
		ListenAddr:        "127.0.0.1:8080",
		TunAddr:           "10.0.0.1/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        false, // Disable FEC for this test
		KeepaliveInterval: 25 * time.Second,
		LogLevel:          "info",
		Peers: []config.PeerConfig{
			{
				Name:       "client1",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
				Keepalive:  25,
			},
			{
				Name:       "client2",
				PSK:        "1111111111111111111111111111111111111111111111111111111111111111",
				TunnelIP:   "10.0.0.3",
				AllowedIPs: []string{"10.0.0.3/32"},
				Keepalive:  25,
			},
			{
				Name:       "client3",
				PSK:        "2222222222222222222222222222222222222222222222222222222222222222",
				TunnelIP:   "10.0.0.4",
				AllowedIPs: []string{"10.0.0.4/32", "192.168.1.0/24"},
				Keepalive:  30,
			},
		},
	}

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer server.Stop()

	peers := server.peerTable.GetAllPeers()
	if len(peers) != 3 {
		t.Errorf("Expected 3 peers, got %d", len(peers))
	}

	// Verify peer IDs are sequential
	for i, p := range peers {
		if p.ID != uint16(i) {
			t.Errorf("Peer %d: expected ID %d, got %d", i, i, p.ID)
		}
	}

	// Verify peer 0 has correct data
	peer0 := server.peerTable.LookupByID(0)
	if peer0 == nil {
		t.Fatal("Peer 0 not found")
	}
	if peer0.Name != "client1" {
		t.Errorf("Peer 0: expected name 'client1', got '%s'", peer0.Name)
	}

	// Verify peer 2 has correct AllowedIPs
	peer2 := server.peerTable.LookupByID(2)
	if peer2 == nil {
		t.Fatal("Peer 2 not found")
	}
	if len(peer2.AllowedIPs) != 2 {
		t.Errorf("Peer 2: expected 2 AllowedIPs, got %d", len(peer2.AllowedIPs))
	}

	// Verify crypto state was initialized
	if peer0.CryptoState == nil {
		t.Error("Peer 0 crypto state not initialized")
	}
	if peer0.CryptoState.ReplayFilter == nil {
		t.Error("Peer 0 replay filter not initialized")
	}

	// Verify reassembly state was initialized
	if peer0.ReassemblyState == nil {
		t.Error("Peer 0 reassembly state not initialized")
	}
	if peer0.ReassemblyState.Table == nil {
		t.Error("Peer 0 reassembly table not initialized")
	}

	// Verify stats were registered for all peers
	for i := 0; i < 3; i++ {
		stats := server.statsManager.GetPeerStats(uint16(i))
		if stats == nil {
			t.Errorf("Peer %d: stats not registered", i)
		}
	}
}

// TestNewServer_InvalidPSK tests server creation fails with invalid PSK
func TestNewServer_InvalidPSK(t *testing.T) {
	cfg := newTestServerConfig(1)
	cfg.Peers[0].PSK = "invalid"

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Expected error for invalid PSK")
	}
}

// TestNewServer_InvalidTunnelIP tests server creation fails with invalid tunnel IP
func TestNewServer_InvalidTunnelIP(t *testing.T) {
	cfg := newTestServerConfig(1)
	cfg.Peers[0].TunnelIP = "invalid"

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Expected error for invalid TunnelIP")
	}
}

// TestNewServer_InvalidAllowedIP tests server creation fails with invalid AllowedIP
func TestNewServer_InvalidAllowedIP(t *testing.T) {
	cfg := newTestServerConfig(1)
	cfg.Peers[0].AllowedIPs = []string{"invalid"}

	_, err := NewServer(cfg)
	if err == nil {
		t.Error("Expected error for invalid AllowedIP")
	}
}

// TestServer_Stop tests graceful shutdown
func TestServer_Stop(t *testing.T) {
	cfg := newTestServerConfig(1)

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	err = server.Stop()
	if err != nil {
		t.Errorf("Stop failed: %v", err)
	}
}

// TestServer_StopIdempotent tests that calling Stop multiple times doesn't panic
func TestServer_StopIdempotent(t *testing.T) {
	cfg := newTestServerConfig(1)

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// First stop
	err = server.Stop()
	if err != nil {
		t.Errorf("First Stop failed: %v", err)
	}

	// Second stop should not panic (channel already closed)
	// We wrap in a defer/recover to catch any panics
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Second Stop panicked: %v", r)
		}
	}()

	// This might return an error but shouldn't panic
	server.Stop()
}

// TestServer_GetStats tests stats retrieval
func TestServer_GetStats(t *testing.T) {
	cfg := newTestServerConfig(2)

	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer server.Stop()

	// Get global stats
	globalStats := server.GetStats()
	if globalStats.PacketsSent != 0 {
		t.Errorf("Expected 0 packets sent, got %d", globalStats.PacketsSent)
	}

	// Get peer stats
	peer0Stats, ok := server.GetPeerStats(0)
	if !ok {
		t.Error("Expected to find peer 0 stats")
	}
	if peer0Stats.PacketsSent != 0 {
		t.Errorf("Peer 0: expected 0 packets sent, got %d", peer0Stats.PacketsSent)
	}

	// Non-existent peer
	_, ok = server.GetPeerStats(999)
	if ok {
		t.Error("Expected to NOT find peer 999 stats")
	}
}

// TestServer_ExtractDstIP tests destination IP extraction
func TestServer_ExtractDstIP(t *testing.T) {
	tests := []struct {
		name   string
		packet []byte
		want   string
	}{
		{
			name: "IPv4 packet",
			packet: []byte{
				0x45, 0x00, 0x00, 0x54, // IPv4 header start
				0x00, 0x00, 0x40, 0x00,
				0x40, 0x01, 0x00, 0x00,
				192, 168, 1, 10, // Source IP
				10, 0, 0, 2, // Destination IP
			},
			want: "10.0.0.2",
		},
		{
			name: "Too small packet",
			packet: []byte{
				0x45, 0x00, 0x00, 0x54,
			},
			want: "invalid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dstIP := extractDstIP(tt.packet)
			if tt.want == "invalid" {
				if dstIP.IsValid() {
					t.Errorf("Expected invalid IP, got %s", dstIP)
				}
			} else {
				if !dstIP.IsValid() || dstIP.String() != tt.want {
					t.Errorf("Expected %s, got %s", tt.want, dstIP)
				}
			}
		})
	}
}

// TestServer_ExtractSrcIP tests source IP extraction
func TestServer_ExtractSrcIP(t *testing.T) {
	tests := []struct {
		name   string
		packet []byte
		want   string
	}{
		{
			name: "IPv4 packet",
			packet: []byte{
				0x45, 0x00, 0x00, 0x54, // IPv4 header start
				0x00, 0x00, 0x40, 0x00,
				0x40, 0x01, 0x00, 0x00,
				192, 168, 1, 10, // Source IP
				10, 0, 0, 2, // Destination IP
			},
			want: "192.168.1.10",
		},
		{
			name: "Too small packet",
			packet: []byte{
				0x45, 0x00, 0x00, 0x54,
			},
			want: "invalid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcIP := extractSrcIP(tt.packet)
			if tt.want == "invalid" {
				if srcIP.IsValid() {
					t.Errorf("Expected invalid IP, got %s", srcIP)
				}
			} else {
				if !srcIP.IsValid() || srcIP.String() != tt.want {
					t.Errorf("Expected %s, got %s", tt.want, srcIP)
				}
			}
		})
	}
}
