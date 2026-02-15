package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/BurntSushi/toml"
)

var (
	ErrInvalidMode        = errors.New("mode must be 'client' or 'server'")
	ErrInvalidCIDR        = errors.New("invalid CIDR notation")
	ErrInvalidPSK         = errors.New("PSK must be valid hex or base64")
	ErrDuplicatePeer      = errors.New("duplicate peer name or tunnel IP")
	ErrInvalidMTU         = errors.New("MTU must be between 576 and 65535")
	ErrInvalidSegmentSize = errors.New("MaxSegmentPayload must be positive and less than MTU")
	ErrInvalidFECShards   = errors.New("FEC shard counts must be positive")
	ErrMissingServerAddr  = errors.New("client mode requires ServerAddr")
	ErrMissingListenAddr  = errors.New("server mode requires ListenAddr")
	ErrInvalidTunnelIP    = errors.New("tunnel IP must be within TunAddr network")
	ErrEmptyPeers         = errors.New("at least one peer must be configured")
)

// PeerConfig defines configuration for a single peer
type PeerConfig struct {
	Name       string   `toml:"name"`
	PSK        string   `toml:"psk"`
	TunnelIP   string   `toml:"tunnel_ip"`
	AllowedIPs []string `toml:"allowed_ips"`
	Keepalive  int      `toml:"keepalive"` // seconds, 0 = disabled
}

// Config represents the complete go-tunnel configuration
type Config struct {
	// Mode: "client" or "server"
	Mode string `toml:"mode"`

	// Server listen address (server mode only)
	ListenAddr string `toml:"listen_addr"`

	// Server address to connect to (client mode only)
	ServerAddr string `toml:"server_addr"`

	// Tunnel address in CIDR notation (e.g., "10.0.0.1/24")
	TunAddr string `toml:"tun_addr"`

	// TUN interface MTU (default: 1500, max: 65535)
	TunMTU int `toml:"tun_mtu"`

	// Maximum payload size per segment (default: 1300)
	MaxSegmentPayload int `toml:"max_segment_payload"`

	// FEC configuration
	FECEnabled      bool `toml:"fec_enabled"`
	FECDataShards   int  `toml:"fec_data_shards"`
	FECParityShards int  `toml:"fec_parity_shards"`

	// Keepalive interval (default: 25s)
	KeepaliveInterval time.Duration `toml:"keepalive_interval"`

	// Rekey interval (default: 2h)
	RekeyInterval time.Duration `toml:"rekey_interval"`

	// Log level (default: "info")
	LogLevel string `toml:"log_level"`

	// Peer configurations
	Peers []PeerConfig `toml:"peers"`
}

// LoadConfig loads and parses a TOML configuration file
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse TOML: %w", err)
	}

	// Apply defaults
	cfg.applyDefaults()

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}

	return &cfg, nil
}

// applyDefaults sets default values for optional fields
func (c *Config) applyDefaults() {
	if c.TunMTU == 0 {
		c.TunMTU = 1500
	}

	if c.MaxSegmentPayload == 0 {
		c.MaxSegmentPayload = 1300
	}

	// FEC defaults
	if c.FECDataShards == 0 {
		c.FECDataShards = 4
	}
	if c.FECParityShards == 0 {
		c.FECParityShards = 2
	}

	// Keepalive default
	if c.KeepaliveInterval == 0 {
		c.KeepaliveInterval = 25 * time.Second
	}

	// Rekey default
	if c.RekeyInterval == 0 {
		c.RekeyInterval = 2 * time.Hour
	}

	// Log level default
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
}

// Validate performs comprehensive validation of the configuration
func (c *Config) Validate() error {
	// Validate mode
	if c.Mode != "client" && c.Mode != "server" {
		return ErrInvalidMode
	}

	// Mode-specific validation
	if c.Mode == "client" && c.ServerAddr == "" {
		return ErrMissingServerAddr
	}
	if c.Mode == "server" && c.ListenAddr == "" {
		return ErrMissingListenAddr
	}

	// Validate TunAddr CIDR
	tunIP, tunNet, err := net.ParseCIDR(c.TunAddr)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidCIDR, c.TunAddr)
	}

	// Validate MTU
	if c.TunMTU < 576 || c.TunMTU > 65535 {
		return ErrInvalidMTU
	}

	// Validate segment size
	if c.MaxSegmentPayload <= 0 || c.MaxSegmentPayload >= c.TunMTU {
		return ErrInvalidSegmentSize
	}

	// Validate FEC shards
	if c.FECEnabled {
		if c.FECDataShards <= 0 || c.FECParityShards <= 0 {
			return ErrInvalidFECShards
		}
	}

	// Validate peers
	if len(c.Peers) == 0 {
		return ErrEmptyPeers
	}

	// Track peer names and IPs for uniqueness
	peerNames := make(map[string]bool)
	tunnelIPs := make(map[string]bool)

	for i, peer := range c.Peers {
		// Validate peer name uniqueness
		if peer.Name == "" {
			return fmt.Errorf("peer %d: name is required", i)
		}
		if peerNames[peer.Name] {
			return fmt.Errorf("%w: peer name '%s'", ErrDuplicatePeer, peer.Name)
		}
		peerNames[peer.Name] = true

		// Validate PSK
		if err := validatePSK(peer.PSK); err != nil {
			return fmt.Errorf("peer %s: %w", peer.Name, err)
		}

		// Validate tunnel IP
		peerIP := net.ParseIP(peer.TunnelIP)
		if peerIP == nil {
			return fmt.Errorf("peer %s: invalid tunnel IP '%s'", peer.Name, peer.TunnelIP)
		}

		// Check tunnel IP is within TunAddr network
		if !tunNet.Contains(peerIP) {
			return fmt.Errorf("peer %s: %w (IP: %s, network: %s)",
				peer.Name, ErrInvalidTunnelIP, peer.TunnelIP, c.TunAddr)
		}

		// Check tunnel IP uniqueness
		if tunnelIPs[peer.TunnelIP] {
			return fmt.Errorf("%w: tunnel IP '%s'", ErrDuplicatePeer, peer.TunnelIP)
		}
		tunnelIPs[peer.TunnelIP] = true

		// Validate tunnel IP is not the same as the local TUN address
		if peerIP.Equal(tunIP) {
			return fmt.Errorf("peer %s: tunnel IP cannot be the same as local TunAddr", peer.Name)
		}

		// Validate AllowedIPs
		for _, allowedIP := range peer.AllowedIPs {
			_, _, err := net.ParseCIDR(allowedIP)
			if err != nil {
				return fmt.Errorf("peer %s: invalid allowed IP '%s': %w",
					peer.Name, allowedIP, ErrInvalidCIDR)
			}
		}

		// Validate keepalive
		if peer.Keepalive < 0 {
			return fmt.Errorf("peer %s: keepalive must be non-negative", peer.Name)
		}
	}

	return nil
}

// validatePSK checks if a PSK is valid hex or base64
func validatePSK(psk string) error {
	if psk == "" {
		return fmt.Errorf("%w: PSK cannot be empty", ErrInvalidPSK)
	}

	// Try hex decoding (common for cryptographic keys)
	if _, err := hex.DecodeString(psk); err == nil {
		// Valid hex - should be at least 32 bytes (256 bits)
		if len(psk) >= 64 { // 32 bytes = 64 hex chars
			return nil
		}
	}

	// Try base64 decoding
	if decoded, err := base64.StdEncoding.DecodeString(psk); err == nil {
		// Valid base64 - should be at least 32 bytes
		if len(decoded) >= 32 {
			return nil
		}
	}

	// Also try URL-safe base64
	if decoded, err := base64.URLEncoding.DecodeString(psk); err == nil {
		if len(decoded) >= 32 {
			return nil
		}
	}

	return fmt.Errorf("%w: must be hex (64+ chars) or base64 (44+ chars) encoding at least 32 bytes",
		ErrInvalidPSK)
}

// GetPeerByName retrieves a peer configuration by name
func (c *Config) GetPeerByName(name string) (*PeerConfig, error) {
	for i := range c.Peers {
		if c.Peers[i].Name == name {
			return &c.Peers[i], nil
		}
	}
	return nil, fmt.Errorf("peer not found: %s", name)
}

// GetPeerByTunnelIP retrieves a peer configuration by tunnel IP
func (c *Config) GetPeerByTunnelIP(tunnelIP string) (*PeerConfig, error) {
	for i := range c.Peers {
		if c.Peers[i].TunnelIP == tunnelIP {
			return &c.Peers[i], nil
		}
	}
	return nil, fmt.Errorf("peer not found with tunnel IP: %s", tunnelIP)
}
