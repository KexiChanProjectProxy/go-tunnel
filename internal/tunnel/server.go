package tunnel

import (
	"encoding/binary"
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

// Server represents a tunnel server instance that manages multiple client peers
type Server struct {
	config         *config.Config
	transport      *transport.Transport
	tunDevice      *tun.Device
	peerTable      *peer.PeerTable
	handshakePeers map[uint16]*handshake.Peer // For handshake.HandleHandshakeInit
	segmenter      *segment.Segmenter         // Shared across all peers
	statsManager   *StatsManager
	logger         *Logger
	stopChan       chan struct{}
	wg             sync.WaitGroup
}

// NewServer creates a new tunnel server
func NewServer(cfg *config.Config) (*Server, error) {
	// Validate config
	if cfg.Mode != "server" {
		return nil, fmt.Errorf("config mode must be 'server', got '%s'", cfg.Mode)
	}

	if cfg.ListenAddr == "" {
		return nil, fmt.Errorf("server mode requires ListenAddr")
	}

	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("server mode requires at least one peer")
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

	// Create UDP transport (server/bind mode)
	transport, err := transport.NewTransport(cfg.ListenAddr)
	if err != nil {
		tunDevice.Close()
		return nil, fmt.Errorf("failed to create transport: %w", err)
	}

	// Create peer table and handshake peer map
	peerTable := peer.NewPeerTable()
	handshakePeers := make(map[uint16]*handshake.Peer)

	// Initialize all peers from config
	for i, peerCfg := range cfg.Peers {
		// Assign sequential peer IDs (peer 0 matches the client's hardcoded ID: 0)
		peerID := uint16(i)

		// Parse PSK
		var psk [32]byte
		if err := parsePSK(peerCfg.PSK, &psk); err != nil {
			tunDevice.Close()
			transport.Close()
			return nil, fmt.Errorf("invalid PSK for peer %d: %w", i, err)
		}

		// Parse TunnelIP
		tunnelIP, err := netip.ParseAddr(peerCfg.TunnelIP)
		if err != nil {
			tunDevice.Close()
			transport.Close()
			return nil, fmt.Errorf("invalid TunnelIP for peer %d: %w", i, err)
		}

		// Parse AllowedIPs
		allowedIPs := make([]netip.Prefix, 0, len(peerCfg.AllowedIPs))
		for _, ipStr := range peerCfg.AllowedIPs {
			prefix, err := netip.ParsePrefix(ipStr)
			if err != nil {
				tunDevice.Close()
				transport.Close()
				return nil, fmt.Errorf("invalid AllowedIP '%s' for peer %d: %w", ipStr, i, err)
			}
			allowedIPs = append(allowedIPs, prefix)
		}

		// Create peer
		p := &peer.Peer{
			ID:         peerID,
			Name:       peerCfg.Name,
			PSK:        psk,
			TunnelIP:   tunnelIP,
			AllowedIPs: allowedIPs,
		}
		p.SetState(peer.StateNew)

		// Set keepalive interval
		keepaliveInterval := cfg.KeepaliveInterval
		if peerCfg.Keepalive > 0 {
			keepaliveInterval = time.Duration(peerCfg.Keepalive) * time.Second
		}
		p.SetKeepalive(keepaliveInterval)

		// Initialize crypto state
		p.CryptoState = &peer.PeerCryptoState{
			SendCipher:   nil, // Will be set during handshake
			RecvCipher:   nil, // Will be set during handshake
			SendCounter:  0,
			RecvCounter:  0,
			ReplayFilter: crypto.NewReplayFilter(),
		}

		// Initialize FEC state if enabled
		if cfg.FECEnabled {
			encoder, err := fec.NewEncoder(cfg.FECDataShards, cfg.FECParityShards)
			if err != nil {
				tunDevice.Close()
				transport.Close()
				return nil, fmt.Errorf("failed to create FEC encoder for peer %d: %w", i, err)
			}

			decoder, err := fec.NewDecoder(cfg.FECDataShards, cfg.FECParityShards)
			if err != nil {
				tunDevice.Close()
				transport.Close()
				return nil, fmt.Errorf("failed to create FEC decoder for peer %d: %w", i, err)
			}

			p.FECState = &peer.PeerFECState{
				Encoder: encoder,
				Decoder: decoder,
			}
		}

		// Initialize reassembly state
		p.ReassemblyState = &peer.PeerReassemblyState{
			Table: segment.NewReassemblyTableWithTimeout(30 * time.Second),
		}

		// Add to peer table
		peerTable.AddPeer(p)

		// Create handshake peer entry
		handshakePeers[peerID] = &handshake.Peer{
			ID:  peerID,
			PSK: psk,
		}
	}

	// Create shared segmenter
	segmenter := segment.NewSegmenter(uint16(cfg.MaxSegmentPayload))

	// Create stats manager
	statsManager := NewStatsManager()
	for _, p := range peerTable.GetAllPeers() {
		statsManager.RegisterPeer(p.ID, p.Name)
	}

	// Create logger
	logger := NewLogger(parseLogLevel(cfg.LogLevel), nil, "server")

	s := &Server{
		config:         cfg,
		transport:      transport,
		tunDevice:      tunDevice,
		peerTable:      peerTable,
		handshakePeers: handshakePeers,
		segmenter:      segmenter,
		statsManager:   statsManager,
		logger:         logger,
		stopChan:       make(chan struct{}),
	}

	return s, nil
}

// Start starts the tunnel server
func (s *Server) Start() error {
	s.logger.Info("Starting tunnel server on %s", s.config.ListenAddr)
	s.logger.Info("TUN device: %s", s.config.TunAddr)
	s.logger.Info("Configured %d peer(s)", len(s.config.Peers))

	// Start processing goroutines
	s.wg.Add(2)
	go s.handleInbound()
	go s.handleOutbound()

	return nil
}

// handleInbound processes packets from UDP transport to TUN device
func (s *Server) handleInbound() {
	defer s.wg.Done()

	for {
		select {
		case <-s.stopChan:
			return
		default:
		}

		// Read from transport
		rawData, sourceAddr, err := s.transport.ReadFrom()
		if err != nil {
			select {
			case <-s.stopChan:
				return
			default:
				s.statsManager.GetGlobalStats().RecordPacketDrop()
				continue
			}
		}

		// Parse tunnel header
		if len(rawData) < wire.TunnelHeaderSize {
			s.statsManager.GetGlobalStats().RecordPacketDrop()
			continue
		}

		header, err := wire.DecodeTunnelHeader(rawData[:wire.TunnelHeaderSize])
		if err != nil {
			s.statsManager.GetGlobalStats().RecordPacketDrop()
			continue
		}

		// Handle handshake init specially (before peer authentication)
		if header.Type == wire.TypeHandshakeInit {
			s.handleHandshakeInit(rawData, sourceAddr)
			continue
		}

		// All other packet types require an established peer
		p := s.peerTable.LookupByID(header.PeerID)
		if p == nil || p.GetState() != peer.StateEstablished {
			s.statsManager.GetGlobalStats().RecordPacketDrop()
			continue
		}

		// Endpoint roaming: update if source changed (post-authentication)
		currentEndpoint := p.GetEndpoint()
		if sourceAddr != currentEndpoint {
			s.logger.Debug("Peer %d endpoint changed: %s -> %s", p.ID, currentEndpoint, sourceAddr)
			s.peerTable.UpdateEndpoint(p, sourceAddr)
		}

		// Update last receive timestamp
		p.SetLastRecv(time.Now())

		// Handle packet based on type
		switch header.Type {
		case wire.TypeData:
			if err := s.processInboundData(p, rawData); err != nil {
				s.logger.Debug("Failed to process data packet from peer %d: %v", p.ID, err)
				s.statsManager.GetGlobalStats().RecordPacketDrop()
			}

		case wire.TypeKeepalive:
			s.sendKeepalive(p)

		case wire.TypeRekey:
			s.handleRekeyMessage(p, rawData)

		default:
			s.statsManager.GetGlobalStats().RecordPacketDrop()
		}
	}
}

// processInboundData handles data packets from a peer
func (s *Server) processInboundData(p *peer.Peer, rawPacket []byte) error {
	payload := rawPacket[wire.TunnelHeaderSize:]

	// Extract counter (8 bytes) from payload
	if len(payload) < 8 {
		return fmt.Errorf("payload too small for counter")
	}

	counter := binary.BigEndian.Uint64(payload[:8])
	ciphertext := payload[8:]

	// Anti-replay check
	if !p.CryptoState.ReplayFilter.Check(counter) {
		return fmt.Errorf("replay detected: counter %d", counter)
	}

	// Decrypt with AEAD
	p.CryptoState.CounterMu.Lock()
	plaintext, err := p.CryptoState.RecvCipher.Open(counter, nil, ciphertext)
	p.CryptoState.CounterMu.Unlock()

	if err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}

	// Record stats (both global and per-peer)
	peerStats := s.statsManager.GetPeerStats(p.ID)
	if peerStats != nil {
		peerStats.Stats.RecordPacketRecv(uint64(len(rawPacket)))
	}
	s.statsManager.GetGlobalStats().RecordPacketRecv(uint64(len(rawPacket)))

	// Handle FEC if enabled
	var segmentData []byte
	if p.FECState != nil {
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
		payloads, err := p.FECState.Decoder.InsertShard(shard)
		if err != nil {
			return fmt.Errorf("FEC insert failed: %w", err)
		}

		if payloads == nil {
			// Not enough shards yet
			return nil
		}

		// Record FEC recovery if we recovered missing shards
		if len(payloads) > int(fecHeader.ShardCount) {
			peerStats := s.statsManager.GetPeerStats(p.ID)
			if peerStats != nil {
				peerStats.Stats.RecordFECRecovery()
			}
			s.statsManager.GetGlobalStats().RecordFECRecovery()
		}

		// Concatenate payloads
		for _, pl := range payloads {
			segmentData = append(segmentData, pl...)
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
	completePacket, complete := p.ReassemblyState.Table.Insert(frag)
	if !complete {
		// More fragments needed
		return nil
	}

	// Extract source IP from inner IP packet
	if len(completePacket) < 20 {
		return fmt.Errorf("packet too small to be valid IP")
	}

	version := completePacket[0] >> 4
	var srcIP netip.Addr

	if version == 4 {
		if len(completePacket) < 20 {
			return fmt.Errorf("IPv4 packet too small")
		}
		srcIP = netip.AddrFrom4([4]byte{completePacket[12], completePacket[13], completePacket[14], completePacket[15]})
	} else if version == 6 {
		if len(completePacket) < 40 {
			return fmt.Errorf("IPv6 packet too small")
		}
		var addr [16]byte
		copy(addr[:], completePacket[8:24])
		srcIP = netip.AddrFrom16(addr)
	} else {
		return fmt.Errorf("invalid IP version: %d", version)
	}

	// CRITICAL SECURITY CHECK: Verify source IP is in peer's AllowedIPs
	// This prevents IP spoofing - peer can only send packets FROM their allowed addresses
	if !p.IsAllowedIP(srcIP) {
		s.logger.Warn("Peer %d attempted to send packet with unauthorized source IP %s", p.ID, srcIP)
		return fmt.Errorf("source IP %s not in peer's AllowedIPs", srcIP)
	}

	// Write to TUN device
	_, err = s.tunDevice.Write(completePacket)
	return err
}

// handleOutbound processes packets from TUN device to UDP transport
func (s *Server) handleOutbound() {
	defer s.wg.Done()

	buffer := make([]byte, 65536)

	for {
		select {
		case <-s.stopChan:
			return
		default:
		}

		// Read from TUN device
		n, err := s.tunDevice.Read(buffer)
		if err != nil {
			select {
			case <-s.stopChan:
				return
			default:
				s.statsManager.GetGlobalStats().RecordPacketDrop()
				continue
			}
		}

		ipPacket := buffer[:n]

		// Extract destination IP
		dstIP := extractDstIP(ipPacket)
		if !dstIP.IsValid() {
			s.statsManager.GetGlobalStats().RecordPacketDrop()
			continue
		}

		// Route to appropriate peer based on destination IP
		targetPeer := peer.RouteByAllowedIPsWithTable(dstIP, s.peerTable)
		if targetPeer == nil || targetPeer.GetState() != peer.StateEstablished {
			s.statsManager.GetGlobalStats().RecordPacketDrop()
			continue
		}

		// Verify peer has a valid endpoint
		endpoint := targetPeer.GetEndpoint()
		if !endpoint.IsValid() {
			s.statsManager.GetGlobalStats().RecordPacketDrop()
			continue
		}

		// Process outbound packet for target peer
		if err := s.processOutboundForPeer(targetPeer, ipPacket); err != nil {
			s.logger.Debug("Failed to send packet to peer %d: %v", targetPeer.ID, err)
			s.statsManager.GetGlobalStats().RecordPacketDrop()
		}
	}
}

// processOutboundForPeer sends a packet to a specific peer
func (s *Server) processOutboundForPeer(p *peer.Peer, ipPacket []byte) error {
	// Segment the packet
	fragments := s.segmenter.Segment(ipPacket)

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
		if p.FECState != nil {
			// Encode with FEC
			shards, err := p.FECState.Encoder.Encode([][]byte{segData})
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

				if err := s.sendEncryptedPacket(p, fecData); err != nil {
					return err
				}
			}
		} else {
			// No FEC, send segment directly
			if err := s.sendEncryptedPacket(p, segData); err != nil {
				return err
			}
		}
	}

	return nil
}

// sendEncryptedPacket encrypts and sends a packet to a peer
func (s *Server) sendEncryptedPacket(p *peer.Peer, plaintext []byte) error {
	// Increment send counter
	p.CryptoState.CounterMu.Lock()
	counter := p.CryptoState.SendCounter
	p.CryptoState.SendCounter++
	p.CryptoState.CounterMu.Unlock()

	// Encrypt with AEAD
	ciphertext, err := p.CryptoState.SendCipher.Seal(counter, nil, plaintext)
	if err != nil {
		return fmt.Errorf("encryption failed: %w", err)
	}

	// Build packet: TunnelHeader + Counter + Ciphertext
	packet := make([]byte, wire.TunnelHeaderSize+8+len(ciphertext))

	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeData,
		PeerID:  p.ID,
		Flags:   0,
	}
	wire.EncodeTunnelHeader(header, packet[:wire.TunnelHeaderSize])

	// Add counter
	binary.BigEndian.PutUint64(packet[wire.TunnelHeaderSize:wire.TunnelHeaderSize+8], counter)

	// Add ciphertext
	copy(packet[wire.TunnelHeaderSize+8:], ciphertext)

	// Send to peer's endpoint
	endpoint := p.GetEndpoint()
	if err := s.transport.WriteTo(packet, endpoint); err != nil {
		return err
	}

	// Update last send timestamp
	p.SetLastSend(time.Now())

	// Record stats (both global and per-peer)
	peerStats := s.statsManager.GetPeerStats(p.ID)
	if peerStats != nil {
		peerStats.Stats.RecordPacketSent(uint64(len(packet)))
	}
	s.statsManager.GetGlobalStats().RecordPacketSent(uint64(len(packet)))

	return nil
}

// handleHandshakeInit processes handshake init messages
func (s *Server) handleHandshakeInit(rawData []byte, sourceAddr netip.AddrPort) {
	// Call handshake handler
	peerID, respMsg, salt, err := handshake.HandleHandshakeInit(rawData, s.handshakePeers)
	if err != nil {
		s.logger.Debug("Handshake init failed from %s: %v", sourceAddr, err)
		s.statsManager.GetGlobalStats().RecordPacketDrop()
		return
	}

	// Send response
	if err := s.transport.WriteTo(respMsg, sourceAddr); err != nil {
		s.logger.Debug("Failed to send handshake response to %s: %v", sourceAddr, err)
		return
	}

	// Lookup peer by ID
	p := s.peerTable.LookupByID(peerID)
	if p == nil {
		s.logger.Error("Handshake succeeded but peer %d not found in table", peerID)
		return
	}

	// Derive session keys
	c2sKey, s2cKey, authKey, err := crypto.DeriveKeys(p.PSK, salt)
	if err != nil {
		s.logger.Error("Failed to derive keys for peer %d: %v", peerID, err)
		return
	}

	// Set up crypto state
	// Server receives C2S (client-to-server) packets
	recvCipher, err := crypto.NewAEADCipher(c2sKey, [4]byte{'C', '2', 'S', 0})
	if err != nil {
		s.logger.Error("Failed to create recv cipher for peer %d: %v", peerID, err)
		return
	}

	// Server sends S2C (server-to-client) packets
	sendCipher, err := crypto.NewAEADCipher(s2cKey, [4]byte{'S', '2', 'C', 0})
	if err != nil {
		s.logger.Error("Failed to create send cipher for peer %d: %v", peerID, err)
		return
	}

	// Update peer crypto state
	p.CryptoState.RecvCipher = recvCipher
	p.CryptoState.SendCipher = sendCipher
	p.CryptoState.SendCounter = 0
	p.CryptoState.RecvCounter = 0
	p.CryptoState.AuthKey = authKey
	p.CryptoState.ReplayFilter = crypto.NewReplayFilter() // Reset replay filter

	// Initialize session keys for rekey management
	sessionKeys, err := peer.NewSessionKeys(s2cKey, c2sKey, authKey, s.config.RekeyInterval)
	if err != nil {
		s.logger.Error("Failed to create session keys for peer %d: %v", peerID, err)
	} else {
		p.CryptoState.SessionKeys = sessionKeys
	}

	// Set peer state to established
	p.SetState(peer.StateEstablished)

	// Update endpoint
	s.peerTable.UpdateEndpoint(p, sourceAddr)

	// Record handshake success (both global and per-peer)
	peerStats := s.statsManager.GetPeerStats(peerID)
	if peerStats != nil {
		peerStats.Stats.RecordHandshake()
	}
	s.statsManager.GetGlobalStats().RecordHandshake()

	s.logger.Info("Peer %d (%s) established from %s", p.ID, p.Name, sourceAddr)
}

// sendKeepalive sends a keepalive packet to a peer
func (s *Server) sendKeepalive(p *peer.Peer) {
	packet := make([]byte, wire.TunnelHeaderSize)
	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeKeepalive,
		PeerID:  p.ID,
		Flags:   0,
	}
	wire.EncodeTunnelHeader(header, packet)

	endpoint := p.GetEndpoint()
	if err := s.transport.WriteTo(packet, endpoint); err != nil {
		s.logger.Debug("Failed to send keepalive to peer %d: %v", p.ID, err)
		return
	}

	p.SetLastSend(time.Now())
}

// handleRekeyMessage processes rekey messages (placeholder for Step 3)
func (s *Server) handleRekeyMessage(p *peer.Peer, rawData []byte) {
	// TODO: Implement in Step 3
	s.logger.Debug("Rekey message received from peer %d (not yet implemented)", p.ID)
}

// Stop stops the tunnel server gracefully
func (s *Server) Stop() error {
	s.logger.Info("Stopping tunnel server")

	// Signal shutdown
	close(s.stopChan)

	// Wait for goroutines
	s.wg.Wait()

	// Close all peer reassembly tables
	for _, p := range s.peerTable.GetAllPeers() {
		if p.ReassemblyState != nil && p.ReassemblyState.Table != nil {
			p.ReassemblyState.Table.Close()
		}
		// FEC decoders don't have a Close method - they clean up via GC
	}

	// Close TUN device
	if s.tunDevice != nil {
		s.tunDevice.Close()
	}

	// Close transport
	if s.transport != nil {
		s.transport.Close()
	}

	s.logger.Info("Server stopped")
	return nil
}

// extractDstIP extracts the destination IP from an IP packet
func extractDstIP(packet []byte) netip.Addr {
	if len(packet) < 20 {
		return netip.Addr{}
	}

	version := packet[0] >> 4

	if version == 4 {
		if len(packet) < 20 {
			return netip.Addr{}
		}
		return netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	} else if version == 6 {
		if len(packet) < 40 {
			return netip.Addr{}
		}
		var addr [16]byte
		copy(addr[:], packet[24:40])
		return netip.AddrFrom16(addr)
	}

	return netip.Addr{}
}

// extractSrcIP extracts the source IP from an IP packet
func extractSrcIP(packet []byte) netip.Addr {
	if len(packet) < 20 {
		return netip.Addr{}
	}

	version := packet[0] >> 4

	if version == 4 {
		if len(packet) < 20 {
			return netip.Addr{}
		}
		return netip.AddrFrom4([4]byte{packet[12], packet[13], packet[14], packet[15]})
	} else if version == 6 {
		if len(packet) < 40 {
			return netip.Addr{}
		}
		var addr [16]byte
		copy(addr[:], packet[8:24])
		return netip.AddrFrom16(addr)
	}

	return netip.Addr{}
}

// GetStats returns a snapshot of server statistics
func (s *Server) GetStats() StatsSnapshot {
	return s.statsManager.GetGlobalSnapshot()
}

// GetPeerStats returns statistics for a specific peer
func (s *Server) GetPeerStats(peerID uint16) (StatsSnapshot, bool) {
	peerStats := s.statsManager.GetPeerStats(peerID)
	if peerStats == nil {
		return StatsSnapshot{}, false
	}
	return peerStats.Stats.GetSnapshot(), true
}

// GetLogger returns the server logger
func (s *Server) GetLogger() *Logger {
	return s.logger
}

// parseLogLevel converts string log level to LogLevel constant
func parseLogLevel(level string) LogLevel {
	switch level {
	case "debug":
		return DEBUG
	case "info":
		return INFO
	case "warn":
		return WARN
	case "error":
		return ERROR
	default:
		return INFO
	}
}
