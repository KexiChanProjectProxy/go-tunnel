package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Example server configuration
const serverConfigTOML = `
# Server configuration for go-tunnel
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"
tun_mtu = 1500
max_segment_payload = 1300

# FEC configuration
fec_enabled = true
fec_data_shards = 4
fec_parity_shards = 2

# Intervals
keepalive_interval = "25s"
rekey_interval = "2h"

# Peers
[[peers]]
name = "client1"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
keepalive = 25

[[peers]]
name = "client2"
psk = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
tunnel_ip = "10.0.0.3"
allowed_ips = ["10.0.0.3/32", "192.168.1.0/24"]
keepalive = 30
`

// Example client configuration
const clientConfigTOML = `
# Client configuration for go-tunnel
mode = "client"
server_addr = "vpn.example.com:4820"
tun_addr = "10.0.0.2/24"
tun_mtu = 1400
max_segment_payload = 1200

# FEC configuration
fec_enabled = true
fec_data_shards = 5
fec_parity_shards = 3

# Intervals
keepalive_interval = "30s"
rekey_interval = "1h30m"

# Peers (server peer from client perspective)
[[peers]]
name = "server"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.1"
allowed_ips = ["0.0.0.0/0"]
keepalive = 0
`

// Minimal config with defaults
const minimalConfigTOML = `
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"

[[peers]]
name = "peer1"
psk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
`

func TestLoadConfig_ServerValid(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "server.toml")

	if err := os.WriteFile(configPath, []byte(serverConfigTOML), 0644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	// Validate basic fields
	if cfg.Mode != "server" {
		t.Errorf("Expected mode 'server', got '%s'", cfg.Mode)
	}

	if cfg.ListenAddr != ":4820" {
		t.Errorf("Expected listen_addr ':4820', got '%s'", cfg.ListenAddr)
	}

	if cfg.TunAddr != "10.0.0.1/24" {
		t.Errorf("Expected tun_addr '10.0.0.1/24', got '%s'", cfg.TunAddr)
	}

	if cfg.TunMTU != 1500 {
		t.Errorf("Expected tun_mtu 1500, got %d", cfg.TunMTU)
	}

	if cfg.MaxSegmentPayload != 1300 {
		t.Errorf("Expected max_segment_payload 1300, got %d", cfg.MaxSegmentPayload)
	}

	// FEC config
	if !cfg.FECEnabled {
		t.Error("Expected FEC to be enabled")
	}

	if cfg.FECDataShards != 4 {
		t.Errorf("Expected 4 data shards, got %d", cfg.FECDataShards)
	}

	if cfg.FECParityShards != 2 {
		t.Errorf("Expected 2 parity shards, got %d", cfg.FECParityShards)
	}

	// Intervals
	if cfg.KeepaliveInterval != 25*time.Second {
		t.Errorf("Expected keepalive 25s, got %v", cfg.KeepaliveInterval)
	}

	if cfg.RekeyInterval != 2*time.Hour {
		t.Errorf("Expected rekey 2h, got %v", cfg.RekeyInterval)
	}

	// Peers
	if len(cfg.Peers) != 2 {
		t.Fatalf("Expected 2 peers, got %d", len(cfg.Peers))
	}

	peer1 := cfg.Peers[0]
	if peer1.Name != "client1" {
		t.Errorf("Expected peer name 'client1', got '%s'", peer1.Name)
	}

	if peer1.TunnelIP != "10.0.0.2" {
		t.Errorf("Expected tunnel IP '10.0.0.2', got '%s'", peer1.TunnelIP)
	}

	if len(peer1.AllowedIPs) != 1 {
		t.Errorf("Expected 1 allowed IP, got %d", len(peer1.AllowedIPs))
	}

	peer2 := cfg.Peers[1]
	if len(peer2.AllowedIPs) != 2 {
		t.Errorf("Expected 2 allowed IPs for client2, got %d", len(peer2.AllowedIPs))
	}
}

func TestLoadConfig_ClientValid(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "client.toml")

	if err := os.WriteFile(configPath, []byte(clientConfigTOML), 0644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	if cfg.Mode != "client" {
		t.Errorf("Expected mode 'client', got '%s'", cfg.Mode)
	}

	if cfg.ServerAddr != "vpn.example.com:4820" {
		t.Errorf("Expected server_addr 'vpn.example.com:4820', got '%s'", cfg.ServerAddr)
	}

	if cfg.TunMTU != 1400 {
		t.Errorf("Expected tun_mtu 1400, got %d", cfg.TunMTU)
	}

	if cfg.FECDataShards != 5 {
		t.Errorf("Expected 5 data shards, got %d", cfg.FECDataShards)
	}

	if cfg.RekeyInterval != 90*time.Minute {
		t.Errorf("Expected rekey 1h30m, got %v", cfg.RekeyInterval)
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "minimal.toml")

	if err := os.WriteFile(configPath, []byte(minimalConfigTOML), 0644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	// Check defaults
	if cfg.TunMTU != 1500 {
		t.Errorf("Expected default MTU 1500, got %d", cfg.TunMTU)
	}

	if cfg.MaxSegmentPayload != 1300 {
		t.Errorf("Expected default segment payload 1300, got %d", cfg.MaxSegmentPayload)
	}

	if cfg.FECDataShards != 4 {
		t.Errorf("Expected default FEC data shards 4, got %d", cfg.FECDataShards)
	}

	if cfg.FECParityShards != 2 {
		t.Errorf("Expected default FEC parity shards 2, got %d", cfg.FECParityShards)
	}

	if cfg.KeepaliveInterval != 25*time.Second {
		t.Errorf("Expected default keepalive 25s, got %v", cfg.KeepaliveInterval)
	}

	if cfg.RekeyInterval != 2*time.Hour {
		t.Errorf("Expected default rekey 2h, got %v", cfg.RekeyInterval)
	}
}

func TestValidate_InvalidMode(t *testing.T) {
	cfg := &Config{
		Mode:       "invalid",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err != ErrInvalidMode {
		t.Errorf("Expected ErrInvalidMode, got %v", err)
	}
}

func TestValidate_ClientMissingServerAddr(t *testing.T) {
	cfg := &Config{
		Mode:    "client",
		TunAddr: "10.0.0.2/24",
		Peers: []PeerConfig{
			{
				Name:       "server",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.1",
				AllowedIPs: []string{"0.0.0.0/0"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err != ErrMissingServerAddr {
		t.Errorf("Expected ErrMissingServerAddr, got %v", err)
	}
}

func TestValidate_ServerMissingListenAddr(t *testing.T) {
	cfg := &Config{
		Mode:    "server",
		TunAddr: "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err != ErrMissingListenAddr {
		t.Errorf("Expected ErrMissingListenAddr, got %v", err)
	}
}

func TestValidate_InvalidCIDR(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1", // Missing /24
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err == nil {
		t.Error("Expected CIDR error, got nil")
	}
	// Error should contain information about invalid CIDR
}

func TestValidate_InvalidMTU(t *testing.T) {
	testCases := []struct {
		name string
		mtu  int
	}{
		{"Too small", 500},
		{"Too large", 70000},
		{"Zero", 0}, // Will be set to default 1500, which is valid
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Mode:       "server",
				ListenAddr: ":4820",
				TunAddr:    "10.0.0.1/24",
				TunMTU:     tc.mtu,
				Peers: []PeerConfig{
					{
						Name:       "peer1",
						PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						TunnelIP:   "10.0.0.2",
						AllowedIPs: []string{"10.0.0.2/32"},
					},
				},
			}
			cfg.applyDefaults()

			err := cfg.Validate()
			if tc.mtu == 0 {
				// Zero gets defaulted to 1500, should be valid
				if err != nil {
					t.Errorf("Expected no error for MTU 0 (defaulted), got %v", err)
				}
			} else {
				if err != ErrInvalidMTU {
					t.Errorf("Expected ErrInvalidMTU, got %v", err)
				}
			}
		})
	}
}

func TestValidate_InvalidSegmentSize(t *testing.T) {
	cfg := &Config{
		Mode:              "server",
		ListenAddr:        ":4820",
		TunAddr:           "10.0.0.1/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1600, // Larger than MTU
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err != ErrInvalidSegmentSize {
		t.Errorf("Expected ErrInvalidSegmentSize, got %v", err)
	}
}

func TestValidate_InvalidPSK(t *testing.T) {
	testCases := []struct {
		name string
		psk  string
	}{
		{"Empty", ""},
		{"Too short hex", "0123456789abcdef"},
		{"Too short base64", "YWJjZA=="},
		{"Invalid chars", "not-hex-or-base64!@#$"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Mode:       "server",
				ListenAddr: ":4820",
				TunAddr:    "10.0.0.1/24",
				Peers: []PeerConfig{
					{
						Name:       "peer1",
						PSK:        tc.psk,
						TunnelIP:   "10.0.0.2",
						AllowedIPs: []string{"10.0.0.2/32"},
					},
				},
			}
			cfg.applyDefaults()

			err := cfg.Validate()
			if err == nil {
				t.Errorf("Expected error for PSK '%s', got nil", tc.psk)
			}
		})
	}
}

func TestValidate_ValidPSKFormats(t *testing.T) {
	testCases := []struct {
		name string
		psk  string
	}{
		{
			"Hex 64 chars",
			"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			"Base64 standard",
			"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v",
		},
		{
			"Base64 URL-safe",
			"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Mode:       "server",
				ListenAddr: ":4820",
				TunAddr:    "10.0.0.1/24",
				Peers: []PeerConfig{
					{
						Name:       "peer1",
						PSK:        tc.psk,
						TunnelIP:   "10.0.0.2",
						AllowedIPs: []string{"10.0.0.2/32"},
					},
				},
			}
			cfg.applyDefaults()

			err := cfg.Validate()
			if err != nil {
				t.Errorf("Expected valid PSK '%s', got error: %v", tc.name, err)
			}
		})
	}
}

func TestValidate_DuplicatePeerName(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
			{
				Name:       "peer1", // Duplicate
				PSK:        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
				TunnelIP:   "10.0.0.3",
				AllowedIPs: []string{"10.0.0.3/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err == nil {
		t.Error("Expected duplicate peer error, got nil")
	}
	// Error should be about duplicate peer name
}

func TestValidate_DuplicateTunnelIP(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
			{
				Name:       "peer2",
				PSK:        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
				TunnelIP:   "10.0.0.2", // Duplicate
				AllowedIPs: []string{"10.0.0.2/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err == nil {
		t.Error("Expected duplicate tunnel IP error, got nil")
	}
	// Error should be about duplicate tunnel IP
}

func TestValidate_TunnelIPOutsideNetwork(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.1.2", // Outside 10.0.0.0/24
				AllowedIPs: []string{"10.0.1.2/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err == nil {
		t.Error("Expected invalid tunnel IP error, got nil")
	}
	// Error should be about tunnel IP outside network
}

func TestValidate_TunnelIPSameAsLocal(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.1", // Same as local TunAddr
				AllowedIPs: []string{"10.0.0.1/32"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err == nil {
		t.Error("Expected error for tunnel IP same as local address")
	}
}

func TestValidate_InvalidAllowedIP(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"invalid-cidr"},
			},
		},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err == nil {
		t.Error("Expected error for invalid allowed IP")
	}
}

func TestValidate_EmptyPeers(t *testing.T) {
	cfg := &Config{
		Mode:       "server",
		ListenAddr: ":4820",
		TunAddr:    "10.0.0.1/24",
		Peers:      []PeerConfig{},
	}
	cfg.applyDefaults()

	err := cfg.Validate()
	if err != ErrEmptyPeers {
		t.Errorf("Expected ErrEmptyPeers, got %v", err)
	}
}

func TestValidate_InvalidFECShards(t *testing.T) {
	cfg := &Config{
		Mode:              "server",
		ListenAddr:        ":4820",
		TunAddr:           "10.0.0.1/24",
		TunMTU:            1500,
		MaxSegmentPayload: 1300,
		FECEnabled:        true,
		FECDataShards:     0, // Invalid - zero
		FECParityShards:   2,
		KeepaliveInterval: 25 * time.Second,
		RekeyInterval:     2 * time.Hour,
		Peers: []PeerConfig{
			{
				Name:       "peer1",
				PSK:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				TunnelIP:   "10.0.0.2",
				AllowedIPs: []string{"10.0.0.2/32"},
			},
		},
	}
	// Don't call applyDefaults() - we want to test invalid state

	err := cfg.Validate()
	if err != ErrInvalidFECShards {
		t.Errorf("Expected ErrInvalidFECShards, got %v", err)
	}
}

func TestGetPeerByName(t *testing.T) {
	cfg := &Config{
		Peers: []PeerConfig{
			{Name: "peer1", TunnelIP: "10.0.0.2"},
			{Name: "peer2", TunnelIP: "10.0.0.3"},
		},
	}

	peer, err := cfg.GetPeerByName("peer2")
	if err != nil {
		t.Fatalf("Expected to find peer2, got error: %v", err)
	}

	if peer.Name != "peer2" || peer.TunnelIP != "10.0.0.3" {
		t.Errorf("Got wrong peer: %+v", peer)
	}

	_, err = cfg.GetPeerByName("nonexistent")
	if err == nil {
		t.Error("Expected error for nonexistent peer")
	}
}

func TestGetPeerByTunnelIP(t *testing.T) {
	cfg := &Config{
		Peers: []PeerConfig{
			{Name: "peer1", TunnelIP: "10.0.0.2"},
			{Name: "peer2", TunnelIP: "10.0.0.3"},
		},
	}

	peer, err := cfg.GetPeerByTunnelIP("10.0.0.3")
	if err != nil {
		t.Fatalf("Expected to find peer with IP 10.0.0.3, got error: %v", err)
	}

	if peer.Name != "peer2" {
		t.Errorf("Expected peer2, got %s", peer.Name)
	}

	_, err = cfg.GetPeerByTunnelIP("10.0.0.99")
	if err == nil {
		t.Error("Expected error for nonexistent tunnel IP")
	}
}

func TestLoadConfig_FileNotFound(t *testing.T) {
	_, err := LoadConfig("/nonexistent/path/config.toml")
	if err == nil {
		t.Error("Expected error for nonexistent file")
	}
}

func TestLoadConfig_InvalidTOML(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "invalid.toml")

	invalidTOML := `
	mode = "server
	invalid toml syntax [[[
	`

	if err := os.WriteFile(configPath, []byte(invalidTOML), 0644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	_, err := LoadConfig(configPath)
	if err == nil {
		t.Error("Expected error for invalid TOML")
	}
}
