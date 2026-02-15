package tunnel

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"go-tunnel/internal/config"
	"go-tunnel/internal/crypto"
	"go-tunnel/internal/fec"
	"go-tunnel/internal/handshake"
	"go-tunnel/internal/peer"
	"go-tunnel/internal/segment"
	"go-tunnel/internal/transport"
	"go-tunnel/internal/tun"
	"go-tunnel/internal/wire"
)

// Client represents a tunnel client that connects to a single server
type Client struct {
	config      *config.Config
	peer        *peer.Peer
	transport   *transport.Transport
	tunDevice   *tun.Device
	segmenter   *segment.Segmenter
	fecEnc      *fec.Encoder
	fecDec      *fec.Decoder
	reassembly  *segment.ReassemblyTable

	// Crypto state
	sendCipher   *crypto.AEADCipher
	recvCipher   *crypto.AEADCipher
	sendCounter  uint64
	recvCounter  uint64
	counterMu    sync.Mutex
	sessionKeys  *peer.SessionKeys
	authKey      [32]byte

	// Observability
	stats       *Stats
	logger      *Logger

	stopChan    chan struct{}
	wg          sync.WaitGroup
}

// NewClient creates a new tunnel client
func NewClient(cfg *config.Config) (*Client, error) {
	// Validate config
	if cfg.Mode != "client" {
		return nil, fmt.Errorf("config mode must be 'client', got '%s'", cfg.Mode)
	}

	if len(cfg.Peers) != 1 {
		return nil, fmt.Errorf("client mode requires exactly 1 peer, got %d", len(cfg.Peers))
	}

	if cfg.ServerAddr == "" {
		return nil, fmt.Errorf("client mode requires ServerAddr")
	}

	// Parse TUN address
	tunIP, tunNet, err := net.ParseCIDR(cfg.TunAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid TunAddr: %w", err)
	}

	// Create TUN device
	tunDevice, err := tun.NewDevice(tun.Config{
		MTU:     cfg.TunMTU,
		IP:      tunIP,
		Netmask: tunNet.Mask,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create TUN device: %w", err)
	}

	// Create UDP transport (dialer mode for client)
	transport, err := transport.NewTransportDialer(cfg.ServerAddr)
	if err != nil {
		tunDevice.Close()
		return nil, fmt.Errorf("failed to create transport: %w", err)
	}

	// Parse server endpoint
	serverAddr, err := netip.ParseAddrPort(cfg.ServerAddr)
	if err != nil {
		tunDevice.Close()
		transport.Close()
		return nil, fmt.Errorf("invalid ServerAddr: %w", err)
	}

	// Create peer from config
	peerCfg := cfg.Peers[0]

	// Parse PSK
	var psk [32]byte
	if err := parsePSK(peerCfg.PSK, &psk); err != nil {
		tunDevice.Close()
		transport.Close()
		return nil, fmt.Errorf("invalid PSK for peer %s: %w", peerCfg.Name, err)
	}

	// Parse tunnel IP
	tunnelIP, err := netip.ParseAddr(peerCfg.TunnelIP)
	if err != nil {
		tunDevice.Close()
		transport.Close()
		return nil, fmt.Errorf("invalid tunnel IP for peer %s: %w", peerCfg.Name, err)
	}

	// Parse allowed IPs
	allowedIPs := make([]netip.Prefix, 0, len(peerCfg.AllowedIPs))
	for _, allowedIP := range peerCfg.AllowedIPs {
		prefix, err := netip.ParsePrefix(allowedIP)
		if err != nil {
			tunDevice.Close()
			transport.Close()
			return nil, fmt.Errorf("invalid allowed IP %s for peer %s: %w", allowedIP, peerCfg.Name, err)
		}
		allowedIPs = append(allowedIPs, prefix)
	}

	// Create peer
	p := &peer.Peer{
		ID:         0, // Client uses peer ID 0
		Name:       peerCfg.Name,
		PSK:        psk,
		TunnelIP:   tunnelIP,
		AllowedIPs: allowedIPs,
	}
	p.SetEndpoint(serverAddr)
	p.SetState(peer.StateNew)

	// Set keepalive interval
	keepaliveInterval := cfg.KeepaliveInterval
	if peerCfg.Keepalive > 0 {
		keepaliveInterval = time.Duration(peerCfg.Keepalive) * time.Second
	}
	p.SetKeepalive(keepaliveInterval)

	// Initialize FEC encoder/decoder
	var fecEncoder *fec.Encoder
	var fecDecoder *fec.Decoder

	if cfg.FECEnabled {
		fecEncoder, err = fec.NewEncoder(cfg.FECDataShards, cfg.FECParityShards)
		if err != nil {
			tunDevice.Close()
			transport.Close()
			return nil, fmt.Errorf("failed to create FEC encoder: %w", err)
		}

		fecDecoder, err = fec.NewDecoder(cfg.FECDataShards, cfg.FECParityShards)
		if err != nil {
			tunDevice.Close()
			transport.Close()
			return nil, fmt.Errorf("failed to create FEC decoder: %w", err)
		}
	}

	// Create reassembly table
	reassemblyTable := segment.NewReassemblyTable()

	// Create segmenter
	segmenter := segment.NewSegmenter(uint16(cfg.MaxSegmentPayload))

	// Initialize stats
	stats := NewStats()

	// Initialize logger
	logLevel, err := ParseLogLevel(cfg.LogLevel)
	if err != nil {
		logLevel = INFO // Default to INFO on parse error
	}
	logger := NewLogger(logLevel, nil, "client")

	client := &Client{
		config:     cfg,
		peer:       p,
		transport:  transport,
		tunDevice:  tunDevice,
		segmenter:  segmenter,
		fecEnc:     fecEncoder,
		fecDec:     fecDecoder,
		reassembly: reassemblyTable,
		stats:      stats,
		logger:     logger,
		stopChan:   make(chan struct{}),
	}

	return client, nil
}

// Start initiates the client connection and starts processing loops
func (c *Client) Start() error {
	// Perform handshake with server
	if err := c.performHandshake(); err != nil {
		return fmt.Errorf("handshake failed: %w", err)
	}

	c.peer.SetState(peer.StateEstablished)

	// Start processing goroutines
	c.wg.Add(3)
	go c.handleInbound()
	go c.handleOutbound()
	go c.handleKeepalive()

	return nil
}

// performHandshake executes the client-side handshake
func (c *Client) performHandshake() error {
	// Create handshake init message
	initMsg, clientNonce, err := handshake.InitiateHandshake(c.peer.ID, c.peer.PSK)
	if err != nil {
		return fmt.Errorf("failed to create handshake init: %w", err)
	}

	// Send handshake init to server
	endpoint := c.peer.GetEndpoint()
	if err := c.transport.WriteTo(initMsg, endpoint); err != nil {
		return fmt.Errorf("failed to send handshake init: %w", err)
	}

	c.peer.SetLastSend(time.Now())

	// Wait for handshake response (with timeout)
	c.transport.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.transport.SetReadDeadline(time.Time{}) // Clear deadline

	respData, respAddr, err := c.transport.ReadFrom()
	if err != nil {
		return fmt.Errorf("failed to receive handshake response: %w", err)
	}

	// Verify response is from server
	if respAddr != endpoint {
		return fmt.Errorf("handshake response from unexpected address: %s (expected %s)", respAddr, endpoint)
	}

	// Process handshake response
	salt, err := handshake.HandleHandshakeResp(respData, c.peer.PSK, clientNonce)
	if err != nil {
		return fmt.Errorf("failed to process handshake response: %w", err)
	}

	// Derive session keys
	c2sKey, s2cKey, authKey, err := crypto.DeriveKeys(c.peer.PSK, salt)
	if err != nil {
		return fmt.Errorf("failed to derive session keys: %w", err)
	}

	// Create AEAD ciphers for send (client-to-server) and receive (server-to-client)
	c.sendCipher, err = crypto.NewAEADCipher(c2sKey, [4]byte{'C', '2', 'S', 0})
	if err != nil {
		return fmt.Errorf("failed to create send cipher: %w", err)
	}

	c.recvCipher, err = crypto.NewAEADCipher(s2cKey, [4]byte{'S', '2', 'C', 0})
	if err != nil {
		return fmt.Errorf("failed to create recv cipher: %w", err)
	}

	c.sendCounter = 0
	c.recvCounter = 0
	c.authKey = authKey
	c.peer.SetLastRecv(time.Now())

	// Initialize session keys for rekey management
	c.sessionKeys, err = peer.NewSessionKeys(c2sKey, s2cKey, authKey, c.config.RekeyInterval)
	if err != nil {
		return fmt.Errorf("failed to create session keys: %w", err)
	}

	// Record successful handshake
	c.stats.RecordHandshake()

	return nil
}

// handleInbound processes packets from UDP transport to TUN device
func (c *Client) handleInbound() {
	defer c.wg.Done()

	for {
		select {
		case <-c.stopChan:
			return
		default:
		}

		// Read from transport
		rawData, sourceAddr, err := c.transport.ReadFrom()
		if err != nil {
			select {
			case <-c.stopChan:
				return
			default:
				c.stats.RecordPacketDrop()
				continue
			}
		}

		// Verify source is the server (with roaming support)
		endpoint := c.peer.GetEndpoint()
		if sourceAddr != endpoint {
			// Update endpoint if it changed (roaming support)
			c.peer.SetEndpoint(sourceAddr)
		}

		// Process the packet
		if err := c.processInbound(rawData); err != nil {
			// Log error but continue
			continue
		}
	}
}

// processInbound handles a single inbound packet from transport
func (c *Client) processInbound(rawPacket []byte) error {
	// Parse tunnel header
	if len(rawPacket) < wire.TunnelHeaderSize {
		c.stats.RecordPacketDrop()
		return fmt.Errorf("packet too small: %d bytes", len(rawPacket))
	}

	header, err := wire.DecodeTunnelHeader(rawPacket[:wire.TunnelHeaderSize])
	if err != nil {
		c.stats.RecordPacketDrop()
		return fmt.Errorf("failed to decode tunnel header: %w", err)
	}

	c.peer.SetLastRecv(time.Now())

	// Handle different packet types
	switch header.Type {
	case wire.TypeData:
		return c.handleDataPacket(rawPacket)
	case wire.TypeKeepalive:
		// Keepalive received, timestamp already updated
		return nil
	case wire.TypeRekey:
		return c.handleRekeyMessage(rawPacket)
	default:
		c.stats.RecordPacketDrop()
		return fmt.Errorf("unexpected packet type: %d", header.Type)
	}
}

// handleDataPacket processes an encrypted data packet
func (c *Client) handleDataPacket(rawPacket []byte) error {
	payload := rawPacket[wire.TunnelHeaderSize:]

	// Decrypt packet: counter (8 bytes) + ciphertext
	if len(payload) < 8 {
		return fmt.Errorf("payload too small for counter")
	}

	counter := binary.BigEndian.Uint64(payload[:8])
	ciphertext := payload[8:]

	// Decrypt with AEAD
	c.counterMu.Lock()
	plaintext, err := c.recvCipher.Open(counter, nil, ciphertext)
	c.counterMu.Unlock()

	if err != nil {
		c.stats.RecordPacketDrop()
		return fmt.Errorf("decryption failed: %w", err)
	}

	// Record successful packet receive
	c.stats.RecordPacketRecv(uint64(len(rawPacket)))

	// Handle FEC if enabled
	var segmentData []byte
	if c.fecDec != nil {
		// Parse FEC header
		if len(plaintext) < wire.FECHeaderSize {
			return fmt.Errorf("plaintext too small for FEC header")
		}

		fecHeader, err := wire.DecodeFECHeader(plaintext[:wire.FECHeaderSize])
		if err != nil {
			return fmt.Errorf("failed to decode FEC header: %w", err)
		}

		// Create FEC shard
		shard := fec.EncodedShard{
			GroupID:    fecHeader.GroupID,
			ShardIdx:   fecHeader.ShardIdx,
			ShardCount: fecHeader.ShardCount,
			Data:       plaintext[wire.FECHeaderSize:],
		}

		// Insert shard and try to reconstruct
		payloads, err := c.fecDec.InsertShard(shard)
		if err != nil {
			return fmt.Errorf("FEC insert failed: %w", err)
		}

		if payloads == nil {
			// Not enough shards yet
			return nil
		}

		// Record FEC recovery (we recovered data from redundant shards)
		c.stats.RecordFECRecovery()

		// Concatenate payloads
		for _, p := range payloads {
			segmentData = append(segmentData, p...)
		}
	} else {
		segmentData = plaintext
	}

	// Handle segmentation/reassembly
	if len(segmentData) < wire.SegHeaderSize {
		return fmt.Errorf("segment data too small for segment header")
	}

	segHeader, err := wire.DecodeSegHeader(segmentData[:wire.SegHeaderSize])
	if err != nil {
		return fmt.Errorf("failed to decode segment header: %w", err)
	}

	// Create fragment
	frag := segment.Fragment{
		PacketID:  segHeader.PacketID,
		FragIdx:   segHeader.FragIdx,
		FragCount: segHeader.FragCount,
		Data:      segmentData[wire.SegHeaderSize:],
	}

	// Insert into reassembly table
	completePacket, complete := c.reassembly.Insert(frag)
	if !complete {
		// More fragments needed
		return nil
	}

	// Extract destination IP and verify against AllowedIPs
	if len(completePacket) < 20 {
		return fmt.Errorf("packet too small to be valid IP")
	}

	// Parse IP header to get destination
	version := completePacket[0] >> 4
	var dstIP netip.Addr

	if version == 4 {
		if len(completePacket) < 20 {
			return fmt.Errorf("IPv4 packet too small")
		}
		dstIP = netip.AddrFrom4([4]byte{completePacket[16], completePacket[17], completePacket[18], completePacket[19]})
	} else if version == 6 {
		if len(completePacket) < 40 {
			return fmt.Errorf("IPv6 packet too small")
		}
		var addr [16]byte
		copy(addr[:], completePacket[24:40])
		dstIP = netip.AddrFrom16(addr)
	} else {
		return fmt.Errorf("invalid IP version: %d", version)
	}

	// Verify destination is allowed
	if !c.peer.IsAllowedIP(dstIP) {
		return fmt.Errorf("destination IP %s not in AllowedIPs", dstIP)
	}

	// Write to TUN device
	_, err = c.tunDevice.Write(completePacket)
	return err
}

// handleOutbound processes packets from TUN device to UDP transport
func (c *Client) handleOutbound() {
	defer c.wg.Done()

	buffer := make([]byte, 65536)

	for {
		select {
		case <-c.stopChan:
			return
		default:
		}

		// Read from TUN device
		n, err := c.tunDevice.Read(buffer)
		if err != nil {
			select {
			case <-c.stopChan:
				return
			default:
				continue
			}
		}

		ipPacket := buffer[:n]

		// Process outbound packet
		if err := c.processOutbound(ipPacket); err != nil {
			// Log error but continue processing
			continue
		}
	}
}

// processOutbound handles a single outbound packet from TUN
func (c *Client) processOutbound(ipPacket []byte) error {
	// Extract destination IP
	if len(ipPacket) < 20 {
		return fmt.Errorf("packet too small to be valid IP")
	}

	version := ipPacket[0] >> 4
	var dstIP netip.Addr

	if version == 4 {
		if len(ipPacket) < 20 {
			return fmt.Errorf("IPv4 packet too small")
		}
		dstIP = netip.AddrFrom4([4]byte{ipPacket[16], ipPacket[17], ipPacket[18], ipPacket[19]})
	} else if version == 6 {
		if len(ipPacket) < 40 {
			return fmt.Errorf("IPv6 packet too small")
		}
		var addr [16]byte
		copy(addr[:], ipPacket[24:40])
		dstIP = netip.AddrFrom16(addr)
	} else {
		return fmt.Errorf("invalid IP version: %d", version)
	}

	// Verify routing: destination should be in peer's AllowedIPs
	if !c.peer.IsAllowedIP(dstIP) {
		c.stats.RecordPacketDrop()
		return fmt.Errorf("destination %s not in peer AllowedIPs", dstIP)
	}

	// Segment the packet
	fragments := c.segmenter.Segment(ipPacket)

	// Process each fragment
	for _, frag := range fragments {
		// Create segment header
		segData := make([]byte, wire.SegHeaderSize+len(frag.Data))
		segHeader := &wire.SegHeader{
			PacketID:  frag.PacketID,
			FragIdx:   frag.FragIdx,
			FragCount: frag.FragCount,
		}
		wire.EncodeSegHeader(segHeader, segData[:wire.SegHeaderSize])
		copy(segData[wire.SegHeaderSize:], frag.Data)

		// Apply FEC if enabled
		var payloadToEncrypt []byte
		if c.fecEnc != nil {
			// TODO: Batch multiple fragments for FEC encoding
			// For now, encode each fragment individually
			shards, err := c.fecEnc.Encode([][]byte{segData})
			if err != nil {
				return fmt.Errorf("FEC encoding failed: %w", err)
			}

			// Send all shards
			for _, shard := range shards {
				fecData := make([]byte, wire.FECHeaderSize+len(shard.Data))
				fecHeader := &wire.FECHeader{
					GroupID:    shard.GroupID,
					ShardIdx:   shard.ShardIdx,
					ShardCount: shard.ShardCount,
				}
				wire.EncodeFECHeader(fecHeader, fecData[:wire.FECHeaderSize])
				copy(fecData[wire.FECHeaderSize:], shard.Data)

				if err := c.sendEncryptedPacket(fecData); err != nil {
					return err
				}
			}
		} else {
			payloadToEncrypt = segData
			if err := c.sendEncryptedPacket(payloadToEncrypt); err != nil {
				return err
			}
		}
	}

	return nil
}

// sendEncryptedPacket encrypts and sends a packet
func (c *Client) sendEncryptedPacket(plaintext []byte) error {
	c.counterMu.Lock()
	counter := c.sendCounter
	c.sendCounter++
	c.counterMu.Unlock()

	// Encrypt with AEAD
	ciphertext, err := c.sendCipher.Seal(counter, nil, plaintext)
	if err != nil {
		return fmt.Errorf("encryption failed: %w", err)
	}

	// Build packet: TunnelHeader + Counter + Ciphertext
	packet := make([]byte, wire.TunnelHeaderSize+8+len(ciphertext))

	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeData,
		PeerID:  c.peer.ID,
		Flags:   0,
	}
	wire.EncodeTunnelHeader(header, packet[:wire.TunnelHeaderSize])

	binary.BigEndian.PutUint64(packet[wire.TunnelHeaderSize:wire.TunnelHeaderSize+8], counter)
	copy(packet[wire.TunnelHeaderSize+8:], ciphertext)

	// Send to server
	endpoint := c.peer.GetEndpoint()
	if err := c.transport.WriteTo(packet, endpoint); err != nil {
		return err
	}

	c.peer.SetLastSend(time.Now())

	// Record successful packet send
	c.stats.RecordPacketSent(uint64(len(packet)))

	return nil
}

// handleKeepalive manages keepalive packets
func (c *Client) handleKeepalive() {
	defer c.wg.Done()

	keepaliveInterval := c.peer.GetKeepalive()
	if keepaliveInterval == 0 {
		keepaliveInterval = 25 * time.Second
	}

	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopChan:
			return
		case <-ticker.C:
			// Check if we need to send keepalive
			lastSend := c.peer.GetLastSend()
			if time.Since(lastSend) >= keepaliveInterval {
				if err := c.sendKeepalive(); err != nil {
					// Log error but continue
					continue
				}
			}

			// Check for session expiry and rekey
			c.checkSessionExpiry()
		}
	}
}

// sendKeepalive sends a keepalive packet
func (c *Client) sendKeepalive() error {
	packet := make([]byte, wire.TunnelHeaderSize)

	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeKeepalive,
		PeerID:  c.peer.ID,
		Flags:   0,
	}

	if err := wire.EncodeTunnelHeader(header, packet); err != nil {
		return err
	}

	endpoint := c.peer.GetEndpoint()
	if err := c.transport.WriteTo(packet, endpoint); err != nil {
		return err
	}

	c.peer.SetLastSend(time.Now())
	return nil
}

// initiateRekey starts a rekey operation
func (c *Client) initiateRekey() {
	// TODO: Full rekey implementation
	// For now, just log that rekey would be initiated
	c.logger.Debug("Rekey needed (not yet fully implemented)")
}

// handleRekeyMessage processes a rekey message from the server
func (c *Client) handleRekeyMessage(rawPacket []byte) error {
	// TODO: Full rekey implementation
	// For now, just log that we received a rekey message
	c.logger.Debug("Rekey message received from server (not yet fully implemented)")
	return nil
}

// checkSessionExpiry checks if the session needs rekeying
func (c *Client) checkSessionExpiry() {
	if c.sessionKeys == nil {
		return
	}

	// Check if we should rekey based on time, message count, or byte count
	if c.sessionKeys.ShouldRekey(1000000, 1<<30) { // 1M messages or 1GB
		c.initiateRekey()
	}
}

// Stop gracefully stops the client
func (c *Client) Stop() error {
	close(c.stopChan)
	c.wg.Wait()

	// Close resources
	if c.reassembly != nil {
		c.reassembly.Close()
	}

	if c.tunDevice != nil {
		c.tunDevice.Close()
	}

	if c.transport != nil {
		c.transport.Close()
	}

	return nil
}

// parsePSK parses a PSK string (hex or base64) into a 32-byte key
func parsePSK(pskStr string, psk *[32]byte) error {
	// Try hex first
	decoded, err := hex.DecodeString(pskStr)
	if err == nil && len(decoded) >= 32 {
		copy(psk[:], decoded[:32])
		return nil
	}

	// Try standard base64
	decoded, err = base64.StdEncoding.DecodeString(pskStr)
	if err == nil && len(decoded) >= 32 {
		copy(psk[:], decoded[:32])
		return nil
	}

	// Try URL-safe base64
	decoded, err = base64.URLEncoding.DecodeString(pskStr)
	if err == nil && len(decoded) >= 32 {
		copy(psk[:], decoded[:32])
		return nil
	}

	return fmt.Errorf("invalid PSK format")
}

// GetStats returns a snapshot of client statistics
func (c *Client) GetStats() StatsSnapshot {
	return c.stats.GetSnapshot()
}

// GetLogger returns the client logger
func (c *Client) GetLogger() *Logger {
	return c.logger
}
