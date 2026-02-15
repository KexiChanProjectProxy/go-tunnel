//go:build integration
// +build integration

package tests

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"go-tunnel/internal/crypto"
	"go-tunnel/internal/fec"
	"go-tunnel/internal/handshake"
	"go-tunnel/internal/peer"
	"go-tunnel/internal/segment"
	"go-tunnel/internal/transport"
	"go-tunnel/internal/wire"
)

// TestHandshakeIntegration tests the complete handshake flow between client and server
func TestHandshakeIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	// Setup test PSK
	var psk [32]byte
	copy(psk[:], "test-psk-12345678901234567890123")

	// Create peer map for handshake
	peers := make(map[uint16]*handshake.Peer)
	peers[0] = &handshake.Peer{
		ID:  0,
		PSK: psk,
	}

	// Create server transport on random port
	serverTransport, err := transport.NewTransport(":0")
	if err != nil {
		t.Fatalf("Failed to create server transport: %v", err)
	}
	defer serverTransport.Close()

	serverAddr := serverTransport.LocalAddr().String()
	t.Logf("Server listening on: %s", serverAddr)

	// Create client transport
	clientTransport, err := transport.NewTransportDialer(serverAddr)
	if err != nil {
		t.Fatalf("Failed to create client transport: %v", err)
	}
	defer clientTransport.Close()

	serverEndpoint, err := netip.ParseAddrPort(serverAddr)
	if err != nil {
		t.Fatalf("Failed to parse server address: %v", err)
	}

	// Channel for handshake completion
	handshakeDone := make(chan error, 1)

	// Server goroutine
	go func() {
		// Wait for handshake init
		serverTransport.SetReadDeadline(time.Now().Add(5 * time.Second))
		initData, clientAddr, err := serverTransport.ReadFrom()
		if err != nil {
			handshakeDone <- err
			return
		}

		// Process handshake init
		peerID, respMsg, salt, err := handshake.HandleHandshakeInit(initData, peers)
		if err != nil {
			handshakeDone <- err
			return
		}

		t.Logf("Server processed handshake for peer ID: %d", peerID)

		// Send handshake response
		if err := serverTransport.WriteTo(respMsg, clientAddr); err != nil {
			handshakeDone <- err
			return
		}

		// Verify keys can be derived
		_, _, _, err = crypto.DeriveKeys(psk, salt)
		handshakeDone <- err
	}()

	// Client handshake
	initMsg, clientNonce, err := handshake.InitiateHandshake(0, psk)
	if err != nil {
		t.Fatalf("Failed to create handshake init: %v", err)
	}

	// Send init to server
	if err := clientTransport.WriteTo(initMsg, serverEndpoint); err != nil {
		t.Fatalf("Failed to send handshake init: %v", err)
	}

	// Wait for response
	clientTransport.SetReadDeadline(time.Now().Add(5 * time.Second))
	respData, _, err := clientTransport.ReadFrom()
	if err != nil {
		t.Fatalf("Failed to receive handshake response: %v", err)
	}

	// Process response
	salt, err := handshake.HandleHandshakeResp(respData, psk, clientNonce)
	if err != nil {
		t.Fatalf("Failed to process handshake response: %v", err)
	}

	// Derive keys
	c2sKey, s2cKey, _, err := crypto.DeriveKeys(psk, salt)
	if err != nil {
		t.Fatalf("Failed to derive keys: %v", err)
	}

	// Verify server handshake completed
	if err := <-handshakeDone; err != nil {
		t.Fatalf("Server handshake failed: %v", err)
	}

	// Verify keys are not zero
	var zeroKey [32]byte
	if bytes.Equal(c2sKey[:], zeroKey[:]) || bytes.Equal(s2cKey[:], zeroKey[:]) {
		t.Error("Derived keys should not be zero")
	}

	t.Log("Handshake completed successfully")
}

// TestPacketFlowIntegration tests the complete packet encryption/decryption flow
func TestPacketFlowIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	// Setup crypto
	var key [32]byte
	copy(key[:], "test-key-123456789012345678901234")

	sendCipher, err := crypto.NewAEADCipher(key, [4]byte{'T', 'S', 'T', '1'})
	if err != nil {
		t.Fatalf("Failed to create send cipher: %v", err)
	}

	recvCipher, err := crypto.NewAEADCipher(key, [4]byte{'T', 'S', 'T', '1'})
	if err != nil {
		t.Fatalf("Failed to create recv cipher: %v", err)
	}

	// Create test IP packet (simple IPv4 ICMP echo request)
	testPacket := []byte{
		0x45, 0x00, 0x00, 0x54, // IPv4 header start
		0x00, 0x00, 0x40, 0x00,
		0x40, 0x01, 0x00, 0x00,
		0x0a, 0x00, 0x00, 0x02, // Source: 10.0.0.2
		0x0a, 0x00, 0x00, 0x01, // Dest: 10.0.0.1
		// ICMP payload (simplified)
		0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	// Segment the packet
	segmenter := segment.NewSegmenter(1300)
	fragments := segmenter.Segment(testPacket)

	if len(fragments) == 0 {
		t.Fatal("Segmentation produced no fragments")
	}

	t.Logf("Packet segmented into %d fragment(s)", len(fragments))

	// Process each fragment through the pipeline
	var receivedFragments []segment.Fragment
	reassembly := segment.NewReassemblyTable()
	defer reassembly.Close()

	for _, frag := range fragments {
		// Encode segment header
		segData := make([]byte, wire.SegHeaderSize+len(frag.Data))
		segHeader := &wire.SegHeader{
			PacketID:  frag.PacketID,
			FragIdx:   frag.FragIdx,
			FragCount: frag.FragCount,
		}
		wire.EncodeSegHeader(segHeader, segData[:wire.SegHeaderSize])
		copy(segData[wire.SegHeaderSize:], frag.Data)

		// Encrypt
		counter := uint64(frag.FragIdx)
		ciphertext, err := sendCipher.Seal(counter, nil, segData)
		if err != nil {
			t.Fatalf("Encryption failed: %v", err)
		}

		// Build wire packet
		packet := make([]byte, wire.TunnelHeaderSize+8+len(ciphertext))
		header := &wire.TunnelHeader{
			Version: 1,
			Type:    wire.TypeData,
			PeerID:  0,
			Flags:   0,
		}
		wire.EncodeTunnelHeader(header, packet[:wire.TunnelHeaderSize])
		binary.BigEndian.PutUint64(packet[wire.TunnelHeaderSize:], counter)
		copy(packet[wire.TunnelHeaderSize+8:], ciphertext)

		// "Transmit" over network (in-memory for test)
		receivedPacket := make([]byte, len(packet))
		copy(receivedPacket, packet)

		// Decrypt
		rxCounter := binary.BigEndian.Uint64(receivedPacket[wire.TunnelHeaderSize : wire.TunnelHeaderSize+8])
		rxCiphertext := receivedPacket[wire.TunnelHeaderSize+8:]

		plaintext, err := recvCipher.Open(rxCounter, nil, rxCiphertext)
		if err != nil {
			t.Fatalf("Decryption failed: %v", err)
		}

		// Decode segment header
		rxSegHeader, err := wire.DecodeSegHeader(plaintext[:wire.SegHeaderSize])
		if err != nil {
			t.Fatalf("Failed to decode segment header: %v", err)
		}

		// Reassemble
		rxFrag := segment.Fragment{
			PacketID:  rxSegHeader.PacketID,
			FragIdx:   rxSegHeader.FragIdx,
			FragCount: rxSegHeader.FragCount,
			Data:      plaintext[wire.SegHeaderSize:],
		}

		receivedFragments = append(receivedFragments, rxFrag)
	}

	// Reassemble all fragments
	var completePacket []byte
	for _, frag := range receivedFragments {
		reassembledPacket, complete := reassembly.Insert(frag)
		if complete {
			completePacket = reassembledPacket
			break
		}
	}

	if completePacket == nil {
		t.Fatal("Packet reassembly failed")
	}

	// Verify packet matches original
	if !bytes.Equal(completePacket, testPacket) {
		t.Errorf("Reassembled packet doesn't match original\nExpected: %x\nGot: %x",
			testPacket, completePacket)
	}

	t.Log("Packet flow test completed successfully")
}

// TestFECRecoveryIntegration tests FEC packet loss recovery
func TestFECRecoveryIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	dataShards := 4
	parityShards := 2

	// Create encoder and decoder
	encoder, err := fec.NewEncoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create FEC encoder: %v", err)
	}

	decoder, err := fec.NewDecoder(dataShards, parityShards)
	if err != nil {
		t.Fatalf("Failed to create FEC decoder: %v", err)
	}

	// Create test payloads
	testData := [][]byte{
		[]byte("payload1-data-test-content-here"),
		[]byte("payload2-more-data-testing-123"),
		[]byte("payload3-additional-test-data!"),
		[]byte("payload4-final-data-packet---"),
	}

	// Encode with FEC
	shards, err := encoder.Encode(testData)
	if err != nil {
		t.Fatalf("FEC encoding failed: %v", err)
	}

	if len(shards) != dataShards+parityShards {
		t.Fatalf("Expected %d shards, got %d", dataShards+parityShards, len(shards))
	}

	t.Logf("Created %d shards (%d data + %d parity)", len(shards), dataShards, parityShards)

	// Simulate packet loss: drop shards 1 and 3 (we can lose up to 2)
	droppedIndices := []int{1, 3}
	receivedShards := make([]fec.EncodedShard, 0)

	for i, shard := range shards {
		dropped := false
		for _, dropIdx := range droppedIndices {
			if i == dropIdx {
				dropped = true
				break
			}
		}
		if !dropped {
			receivedShards = append(receivedShards, shard)
		}
	}

	t.Logf("Simulated loss of %d packets (indices: %v)", len(droppedIndices), droppedIndices)
	t.Logf("Received %d shards", len(receivedShards))

	// Decode with FEC recovery
	var recovered [][]byte
	for _, shard := range receivedShards {
		payloads, err := decoder.InsertShard(shard)
		if err != nil {
			t.Fatalf("FEC decode failed: %v", err)
		}
		if payloads != nil {
			recovered = payloads
			break
		}
	}

	if recovered == nil {
		t.Fatal("FEC recovery failed - no payloads recovered")
	}

	// Verify recovered data matches original
	if len(recovered) != len(testData) {
		t.Fatalf("Expected %d recovered payloads, got %d", len(testData), len(recovered))
	}

	for i, original := range testData {
		// Trim recovered data to original length (FEC may add padding)
		recoveredData := recovered[i]
		if len(recoveredData) > len(original) {
			recoveredData = recoveredData[:len(original)]
		}

		if !bytes.Equal(recoveredData, original) {
			t.Errorf("Recovered payload %d doesn't match original\nExpected: %s\nGot: %s",
				i, string(original), string(recoveredData))
		}
	}

	t.Log("FEC recovery test completed successfully - all data recovered")
}

// TestMultiPeerRouting tests routing between multiple peers
func TestMultiPeerRouting(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	// Create peer manager
	peerTable := peer.NewPeerTable()

	// Create test peers
	var psk1, psk2, psk3 [32]byte
	copy(psk1[:], "peer1-psk-1234567890123456789012")
	copy(psk2[:], "peer2-psk-1234567890123456789012")
	copy(psk3[:], "peer3-psk-1234567890123456789012")

	peer1 := &peer.Peer{
		ID:       1,
		Name:     "peer1",
		PSK:      psk1,
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
			netip.MustParsePrefix("192.168.1.0/24"),
		},
	}

	peer2 := &peer.Peer{
		ID:       2,
		Name:     "peer2",
		PSK:      psk2,
		TunnelIP: netip.MustParseAddr("10.0.0.3"),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.3/32"),
			netip.MustParsePrefix("192.168.2.0/24"),
		},
	}

	peer3 := &peer.Peer{
		ID:       3,
		Name:     "peer3",
		PSK:      psk3,
		TunnelIP: netip.MustParseAddr("10.0.0.4"),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.4/32"),
		},
	}

	// Add peers to table
	peerTable.AddPeer(peer1)
	peerTable.AddPeer(peer2)
	peerTable.AddPeer(peer3)

	// Test routing decisions
	testCases := []struct {
		destIP       string
		expectedPeer string
		shouldRoute  bool
	}{
		{"10.0.0.2", "peer1", true},
		{"10.0.0.3", "peer2", true},
		{"10.0.0.4", "peer3", true},
		{"192.168.1.10", "peer1", true},  // Via peer1's allowed subnet
		{"192.168.2.10", "peer2", true},  // Via peer2's allowed subnet
		{"192.168.3.10", "", false},      // No route
		{"8.8.8.8", "", false},           // No route
	}

	for _, tc := range testCases {
		t.Run(tc.destIP, func(t *testing.T) {
			destAddr := netip.MustParseAddr(tc.destIP)

			// Find peer by checking AllowedIPs
			var routedPeer *peer.Peer
			for _, p := range peerTable.GetAllPeers() {
				if p.IsAllowedIP(destAddr) {
					routedPeer = p
					break
				}
			}

			if tc.shouldRoute {
				if routedPeer == nil {
					t.Errorf("Expected route to %s, but got nil peer", tc.expectedPeer)
					return
				}
				if routedPeer.Name != tc.expectedPeer {
					t.Errorf("Expected route to %s, got %s", tc.expectedPeer, routedPeer.Name)
				}
			} else {
				if routedPeer != nil {
					t.Errorf("Expected no route, but got peer %s", routedPeer.Name)
				}
			}
		})
	}

	t.Log("Multi-peer routing test completed successfully")
}

// TestEndpointRoaming tests that peer endpoints can be updated dynamically
func TestEndpointRoaming(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	// Create a peer
	var psk [32]byte
	copy(psk[:], "test-psk-12345678901234567890123")

	p := &peer.Peer{
		ID:       1,
		Name:     "roaming-peer",
		PSK:      psk,
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
		},
	}

	// Set initial endpoint
	initialEndpoint := netip.MustParseAddrPort("192.168.1.100:12345")
	p.SetEndpoint(initialEndpoint)

	if p.GetEndpoint() != initialEndpoint {
		t.Errorf("Initial endpoint not set correctly: expected %v, got %v",
			initialEndpoint, p.GetEndpoint())
	}

	// Simulate roaming - peer moves to new network
	newEndpoint := netip.MustParseAddrPort("203.0.113.50:54321")
	p.SetEndpoint(newEndpoint)

	if p.GetEndpoint() != newEndpoint {
		t.Errorf("Endpoint not updated after roaming: expected %v, got %v",
			newEndpoint, p.GetEndpoint())
	}

	// Verify peer state is still valid
	if p.ID != 1 || p.Name != "roaming-peer" {
		t.Error("Peer properties changed after endpoint update")
	}

	t.Log("Endpoint roaming test completed successfully")
}

// TestKeepaliveIntegration tests the keepalive mechanism
func TestKeepaliveIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	// Create transports
	serverTransport, err := transport.NewTransport(":0")
	if err != nil {
		t.Fatalf("Failed to create server transport: %v", err)
	}
	defer serverTransport.Close()

	serverAddr := serverTransport.LocalAddr().String()
	t.Logf("Server listening on: %s", serverAddr)

	clientTransport, err := transport.NewTransportDialer(serverAddr)
	if err != nil {
		t.Fatalf("Failed to create client transport: %v", err)
	}
	defer clientTransport.Close()

	serverEndpoint, err := netip.ParseAddrPort(serverAddr)
	if err != nil {
		t.Fatalf("Failed to parse server address: %v", err)
	}

	// Create keepalive packet
	keepalivePacket := make([]byte, wire.TunnelHeaderSize)
	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeKeepalive,
		PeerID:  1,
		Flags:   0,
	}

	if err := wire.EncodeTunnelHeader(header, keepalivePacket); err != nil {
		t.Fatalf("Failed to encode keepalive header: %v", err)
	}

	// Server receives keepalive
	receiveDone := make(chan error, 1)
	go func() {
		serverTransport.SetReadDeadline(time.Now().Add(2 * time.Second))
		data, _, err := serverTransport.ReadFrom()
		if err != nil {
			receiveDone <- err
			return
		}

		// Verify it's a keepalive
		if len(data) < wire.TunnelHeaderSize {
			receiveDone <- err
			return
		}

		rxHeader, err := wire.DecodeTunnelHeader(data[:wire.TunnelHeaderSize])
		if err != nil {
			receiveDone <- err
			return
		}

		if rxHeader.Type != wire.TypeKeepalive {
			receiveDone <- err
			return
		}

		receiveDone <- nil
	}()

	// Client sends keepalive
	if err := clientTransport.WriteTo(keepalivePacket, serverEndpoint); err != nil {
		t.Fatalf("Failed to send keepalive: %v", err)
	}

	// Wait for server to receive
	if err := <-receiveDone; err != nil {
		t.Fatalf("Server failed to receive keepalive: %v", err)
	}

	t.Log("Keepalive test completed successfully")
}

// BenchmarkPacketEncryption benchmarks the encryption pipeline
func BenchmarkPacketEncryption(b *testing.B) {
	var key [32]byte
	copy(key[:], "bench-key-12345678901234567890123")

	cipher, err := crypto.NewAEADCipher(key, [4]byte{'B', 'N', 'C', 'H'})
	if err != nil {
		b.Fatalf("Failed to create cipher: %v", err)
	}

	payload := make([]byte, 1300)
	for i := range payload {
		payload[i] = byte(i % 256)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := cipher.Seal(uint64(i), nil, payload)
		if err != nil {
			b.Fatalf("Encryption failed: %v", err)
		}
	}
}

// BenchmarkPacketDecryption benchmarks the decryption pipeline
func BenchmarkPacketDecryption(b *testing.B) {
	var key [32]byte
	copy(key[:], "bench-key-12345678901234567890123")

	cipher, err := crypto.NewAEADCipher(key, [4]byte{'B', 'N', 'C', 'H'})
	if err != nil {
		b.Fatalf("Failed to create cipher: %v", err)
	}

	payload := make([]byte, 1300)
	ciphertext, err := cipher.Seal(0, nil, payload)
	if err != nil {
		b.Fatalf("Failed to create test ciphertext: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := cipher.Open(0, nil, ciphertext)
		if err != nil {
			b.Fatalf("Decryption failed: %v", err)
		}
	}
}

// BenchmarkFECEncode benchmarks FEC encoding
func BenchmarkFECEncode(b *testing.B) {
	encoder, err := fec.NewEncoder(4, 2)
	if err != nil {
		b.Fatalf("Failed to create encoder: %v", err)
	}

	payloads := [][]byte{
		make([]byte, 1300),
		make([]byte, 1300),
		make([]byte, 1300),
		make([]byte, 1300),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := encoder.Encode(payloads)
		if err != nil {
			b.Fatalf("Encoding failed: %v", err)
		}
	}
}

// BenchmarkSegmentation benchmarks packet segmentation
func BenchmarkSegmentation(b *testing.B) {
	segmenter := segment.NewSegmenter(1300)
	packet := make([]byte, 4096)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = segmenter.Segment(packet)
	}
}
