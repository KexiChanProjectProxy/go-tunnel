package tunnel

import (
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"go-tunnel/internal/config"
)

// TestNewClient_ValidConfig tests client creation with valid configuration
func TestNewClient_ValidConfig(t *testing.T) {
	cfg := &config.Config{
		Mode:              "client",
		ServerAddr:        "127.0.0.1:8080",
		TunAddr:           "10.0.0.2/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        true,
		FECDataShards:     4,
		FECParityShards:   2,
		KeepaliveInterval: 25 * time.Second,
		Peers: []config.PeerConfig{
			{
				Name:       "server",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
				Keepalive:  25,
			},
		},
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Stop()

	if client.peer == nil {
		t.Error("Expected peer to be created")
	}

	if client.peer.Name != "server" {
		t.Errorf("Expected peer name 'server', got '%s'", client.peer.Name)
	}

	if client.tunDevice == nil {
		t.Error("Expected TUN device to be created")
	}

	if client.transport == nil {
		t.Error("Expected transport to be created")
	}

	if client.segmenter == nil {
		t.Error("Expected segmenter to be created")
	}

	if client.fecEnc == nil {
		t.Error("Expected FEC encoder to be created")
	}

	if client.fecDec == nil {
		t.Error("Expected FEC decoder to be created")
	}

	if client.reassembly == nil {
		t.Error("Expected reassembly table to be created")
	}
}

// TestNewClient_InvalidMode tests client creation fails with wrong mode
func TestNewClient_InvalidMode(t *testing.T) {
	cfg := &config.Config{
		Mode:       "server",
		ServerAddr: "127.0.0.1:8080",
		TunAddr:    "10.0.0.2/24",
		Peers: []config.PeerConfig{
			{
				Name:       "peer",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for server mode")
	}
}

// TestNewClient_NoPeers tests client creation fails with no peers
func TestNewClient_NoPeers(t *testing.T) {
	cfg := &config.Config{
		Mode:       "client",
		ServerAddr: "127.0.0.1:8080",
		TunAddr:    "10.0.0.2/24",
		Peers:      []config.PeerConfig{},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for no peers")
	}
}

// TestNewClient_MultiplePeers tests client creation fails with multiple peers
func TestNewClient_MultiplePeers(t *testing.T) {
	cfg := &config.Config{
		Mode:       "client",
		ServerAddr: "127.0.0.1:8080",
		TunAddr:    "10.0.0.2/24",
		Peers: []config.PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
			{
				Name:       "peer2",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.3",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for multiple peers")
	}
}

// TestNewClient_NoServerAddr tests client creation fails without server address
func TestNewClient_NoServerAddr(t *testing.T) {
	cfg := &config.Config{
		Mode:    "client",
		TunAddr: "10.0.0.2/24",
		Peers: []config.PeerConfig{
			{
				Name:       "peer",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for missing ServerAddr")
	}
}

// TestNewClient_InvalidPSK tests client creation fails with invalid PSK
func TestNewClient_InvalidPSK(t *testing.T) {
	cfg := &config.Config{
		Mode:       "client",
		ServerAddr: "127.0.0.1:8080",
		TunAddr:    "10.0.0.2/24",
		Peers: []config.PeerConfig{
			{
				Name:       "peer",
				PSK:        "invalid",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for invalid PSK")
	}
}

// TestNewClient_InvalidTunnelIP tests client creation fails with invalid tunnel IP
func TestNewClient_InvalidTunnelIP(t *testing.T) {
	cfg := &config.Config{
		Mode:       "client",
		ServerAddr: "127.0.0.1:8080",
		TunAddr:    "10.0.0.2/24",
		Peers: []config.PeerConfig{
			{
				Name:       "peer",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "invalid",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for invalid tunnel IP")
	}
}

// TestNewClient_InvalidAllowedIP tests client creation fails with invalid allowed IP
func TestNewClient_InvalidAllowedIP(t *testing.T) {
	cfg := &config.Config{
		Mode:       "client",
		ServerAddr: "127.0.0.1:8080",
		TunAddr:    "10.0.0.2/24",
		Peers: []config.PeerConfig{
			{
				Name:       "peer",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"invalid"},
			},
		},
	}

	_, err := NewClient(cfg)
	if err == nil {
		t.Error("Expected error for invalid allowed IP")
	}
}

// TestNewClient_FECDisabled tests client creation without FEC
func TestNewClient_FECDisabled(t *testing.T) {
	cfg := &config.Config{
		Mode:              "client",
		ServerAddr:        "127.0.0.1:8080",
		TunAddr:           "10.0.0.2/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        false,
		KeepaliveInterval: 25 * time.Second,
		Peers: []config.PeerConfig{
			{
				Name:       "server",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Stop()

	if client.fecEnc != nil {
		t.Error("Expected FEC encoder to be nil when FEC disabled")
	}

	if client.fecDec != nil {
		t.Error("Expected FEC decoder to be nil when FEC disabled")
	}
}

// TestParsePSK_Hex tests PSK parsing from hex string
func TestParsePSK_Hex(t *testing.T) {
	hexPSK := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var psk [32]byte

	err := parsePSK(hexPSK, &psk)
	if err != nil {
		t.Fatalf("parsePSK failed: %v", err)
	}

	expected, _ := hex.DecodeString(hexPSK)
	for i := 0; i < 32; i++ {
		if psk[i] != expected[i] {
			t.Errorf("PSK byte %d: expected %x, got %x", i, expected[i], psk[i])
		}
	}
}

// TestParsePSK_Base64 tests PSK parsing from base64 string
func TestParsePSK_Base64(t *testing.T) {
	// Base64 encoding of 32 zero bytes
	base64PSK := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	var psk [32]byte

	err := parsePSK(base64PSK, &psk)
	if err != nil {
		t.Fatalf("parsePSK failed: %v", err)
	}

	for i := 0; i < 32; i++ {
		if psk[i] != 0 {
			t.Errorf("PSK byte %d: expected 0, got %x", i, psk[i])
		}
	}
}

// TestParsePSK_Invalid tests PSK parsing fails with invalid string
func TestParsePSK_Invalid(t *testing.T) {
	var psk [32]byte
	err := parsePSK("invalid", &psk)
	if err == nil {
		t.Error("Expected error for invalid PSK")
	}
}

// TestClient_Stop tests graceful shutdown
func TestClient_Stop(t *testing.T) {
	cfg := &config.Config{
		Mode:              "client",
		ServerAddr:        "127.0.0.1:8080",
		TunAddr:           "10.0.0.2/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        false,
		KeepaliveInterval: 25 * time.Second,
		Peers: []config.PeerConfig{
			{
				Name:       "server",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Stop should not error
	err = client.Stop()
	if err != nil {
		t.Errorf("Stop failed: %v", err)
	}

	// Second stop should not error
	err = client.Stop()
	if err != nil {
		t.Errorf("Second Stop failed: %v", err)
	}
}

// TestClient_PeerConfiguration tests peer configuration is correctly set
func TestClient_PeerConfiguration(t *testing.T) {
	cfg := &config.Config{
		Mode:              "client",
		ServerAddr:        "192.168.1.1:8080",
		TunAddr:           "10.0.0.2/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        false,
		KeepaliveInterval: 30 * time.Second,
		Peers: []config.PeerConfig{
			{
				Name:       "test-server",
				PSK:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"10.0.0.0/24", "192.168.0.0/16"},
				Keepalive:  20,
			},
		},
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Stop()

	// Check peer ID
	if client.peer.ID != 0 {
		t.Errorf("Expected peer ID 0, got %d", client.peer.ID)
	}

	// Check peer name
	if client.peer.Name != "test-server" {
		t.Errorf("Expected peer name 'test-server', got '%s'", client.peer.Name)
	}

	// Check tunnel IP
	expectedIP := netip.MustParseAddr("10.0.0.1")
	if client.peer.TunnelIP != expectedIP {
		t.Errorf("Expected tunnel IP %s, got %s", expectedIP, client.peer.TunnelIP)
	}

	// Check allowed IPs
	if len(client.peer.AllowedIPs) != 2 {
		t.Errorf("Expected 2 allowed IPs, got %d", len(client.peer.AllowedIPs))
	}

	// Check endpoint
	expectedEndpoint := netip.MustParseAddrPort("192.168.1.1:8080")
	if client.peer.GetEndpoint() != expectedEndpoint {
		t.Errorf("Expected endpoint %s, got %s", expectedEndpoint, client.peer.GetEndpoint())
	}

	// Check keepalive interval (should use peer-specific keepalive)
	expectedKeepalive := 20 * time.Second
	if client.peer.GetKeepalive() != expectedKeepalive {
		t.Errorf("Expected keepalive %s, got %s", expectedKeepalive, client.peer.GetKeepalive())
	}

	// Check initial state
	if client.peer.GetState() != 0 { // StateNew
		t.Errorf("Expected initial state StateNew (0), got %d", client.peer.GetState())
	}
}

// TestSendKeepalive tests keepalive packet creation
func TestSendKeepalive(t *testing.T) {
	cfg := &config.Config{
		Mode:              "client",
		ServerAddr:        "127.0.0.1:8080",
		TunAddr:           "10.0.0.2/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        false,
		KeepaliveInterval: 25 * time.Second,
		Peers: []config.PeerConfig{
			{
				Name:       "server",
				PSK:        "0000000000000000000000000000000000000000000000000000000000000000",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Stop()

	// Record last send time
	beforeSend := client.peer.GetLastSend()

	// Send keepalive
	err = client.sendKeepalive()
	if err != nil {
		t.Errorf("sendKeepalive failed: %v", err)
	}

	// Check that last send time was updated
	afterSend := client.peer.GetLastSend()
	if !afterSend.After(beforeSend) {
		t.Error("Expected last send time to be updated after sending keepalive")
	}
}
