package handshake

import (
	"bytes"
	"crypto/rand"
	"testing"

	"go-tunnel/internal/wire"
)

// TestFullHandshakeFlow tests a complete client-server handshake
func TestFullHandshakeFlow(t *testing.T) {
	// Setup: Create a peer with PSK
	var psk [32]byte
	copy(psk[:], "test-pre-shared-key-1234567890ab")
	peerID := uint16(42)

	peers := map[uint16]*Peer{
		peerID: {
			ID:  peerID,
			PSK: psk,
		},
	}

	// Step 1: Client initiates handshake
	initMsg, clientNonce, err := InitiateHandshake(peerID, psk)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}

	if len(initMsg) != HandshakeInitSize {
		t.Errorf("InitMsg size wrong: got %d, want %d", len(initMsg), HandshakeInitSize)
	}

	// Verify client nonce is not all zeros
	var zeroNonce [32]byte
	if bytes.Equal(clientNonce[:], zeroNonce[:]) {
		t.Error("Client nonce should not be all zeros")
	}

	// Step 2: Server handles init
	receivedPeerID, respMsg, serverSalt, err := HandleHandshakeInit(initMsg, peers)
	if err != nil {
		t.Fatalf("HandleHandshakeInit failed: %v", err)
	}

	if receivedPeerID != peerID {
		t.Errorf("PeerID mismatch: got %d, want %d", receivedPeerID, peerID)
	}

	if len(respMsg) != HandshakeRespSize {
		t.Errorf("RespMsg size wrong: got %d, want %d", len(respMsg), HandshakeRespSize)
	}

	if len(serverSalt) != NonceSize*2 {
		t.Errorf("Salt size wrong: got %d, want %d", len(serverSalt), NonceSize*2)
	}

	// Step 3: Client handles response
	clientSalt, err := HandleHandshakeResp(respMsg, psk, clientNonce)
	if err != nil {
		t.Fatalf("HandleHandshakeResp failed: %v", err)
	}

	// Step 4: Verify salts match
	if !bytes.Equal(clientSalt, serverSalt) {
		t.Error("Client and server salts don't match")
	}

	// Verify salt starts with client nonce
	if !bytes.Equal(clientSalt[0:NonceSize], clientNonce[:]) {
		t.Error("Salt doesn't start with client nonce")
	}
}

// TestHandshakeWithCorrectPSK tests that correct PSK is accepted
func TestHandshakeWithCorrectPSK(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(100)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}

	initMsg, clientNonce, err := InitiateHandshake(peerID, psk)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}

	_, respMsg, _, err := HandleHandshakeInit(initMsg, peers)
	if err != nil {
		t.Fatalf("HandleHandshakeInit should succeed with correct PSK: %v", err)
	}

	_, err = HandleHandshakeResp(respMsg, psk, clientNonce)
	if err != nil {
		t.Fatalf("HandleHandshakeResp should succeed with correct PSK: %v", err)
	}
}

// TestHandshakeWithWrongPSK tests that wrong PSK is rejected
func TestHandshakeWithWrongPSK(t *testing.T) {
	var correctPSK, wrongPSK [32]byte
	rand.Read(correctPSK[:])
	rand.Read(wrongPSK[:])
	peerID := uint16(100)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: correctPSK},
	}

	// Client uses wrong PSK
	initMsg, _, err := InitiateHandshake(peerID, wrongPSK)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}

	// Server should reject due to HMAC mismatch
	_, _, _, err = HandleHandshakeInit(initMsg, peers)
	if err == nil {
		t.Error("HandleHandshakeInit should fail with wrong PSK")
	}
}

// TestHandshakeResponseWithWrongPSK tests client rejecting wrong server response
func TestHandshakeResponseWithWrongPSK(t *testing.T) {
	var psk1, psk2 [32]byte
	rand.Read(psk1[:])
	rand.Read(psk2[:])
	peerID := uint16(100)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk1},
	}

	// Client initiates with psk1
	initMsg, clientNonce, err := InitiateHandshake(peerID, psk1)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}

	// Server responds correctly with psk1
	_, respMsg, _, err := HandleHandshakeInit(initMsg, peers)
	if err != nil {
		t.Fatalf("HandleHandshakeInit failed: %v", err)
	}

	// Client tries to verify with psk2 (should fail)
	_, err = HandleHandshakeResp(respMsg, psk2, clientNonce)
	if err == nil {
		t.Error("HandleHandshakeResp should fail when verifying with wrong PSK")
	}
}

// TestPerPeerPSKIsolation tests multiple peers with different PSKs
func TestPerPeerPSKIsolation(t *testing.T) {
	// Create 3 peers with different PSKs
	var psk1, psk2, psk3 [32]byte
	rand.Read(psk1[:])
	rand.Read(psk2[:])
	rand.Read(psk3[:])

	peers := map[uint16]*Peer{
		1: {ID: 1, PSK: psk1},
		2: {ID: 2, PSK: psk2},
		3: {ID: 3, PSK: psk3},
	}

	// Peer 1 handshake
	initMsg1, nonce1, err := InitiateHandshake(1, psk1)
	if err != nil {
		t.Fatalf("Peer 1 InitiateHandshake failed: %v", err)
	}

	peerID1, respMsg1, salt1, err := HandleHandshakeInit(initMsg1, peers)
	if err != nil {
		t.Fatalf("Peer 1 HandleHandshakeInit failed: %v", err)
	}
	if peerID1 != 1 {
		t.Errorf("Expected peer ID 1, got %d", peerID1)
	}

	clientSalt1, err := HandleHandshakeResp(respMsg1, psk1, nonce1)
	if err != nil {
		t.Fatalf("Peer 1 HandleHandshakeResp failed: %v", err)
	}
	if !bytes.Equal(clientSalt1, salt1) {
		t.Error("Peer 1 salt mismatch")
	}

	// Peer 2 handshake
	initMsg2, nonce2, err := InitiateHandshake(2, psk2)
	if err != nil {
		t.Fatalf("Peer 2 InitiateHandshake failed: %v", err)
	}

	peerID2, respMsg2, salt2, err := HandleHandshakeInit(initMsg2, peers)
	if err != nil {
		t.Fatalf("Peer 2 HandleHandshakeInit failed: %v", err)
	}
	if peerID2 != 2 {
		t.Errorf("Expected peer ID 2, got %d", peerID2)
	}

	clientSalt2, err := HandleHandshakeResp(respMsg2, psk2, nonce2)
	if err != nil {
		t.Fatalf("Peer 2 HandleHandshakeResp failed: %v", err)
	}
	if !bytes.Equal(clientSalt2, salt2) {
		t.Error("Peer 2 salt mismatch")
	}

	// Salts should be different (different nonces)
	if bytes.Equal(salt1, salt2) {
		t.Error("Different peer handshakes should produce different salts")
	}

	// Cross-verification should fail (peer 1's init with peer 2's PSK)
	_, _, _, err = HandleHandshakeInit(initMsg1, map[uint16]*Peer{
		1: {ID: 1, PSK: psk2}, // Wrong PSK for peer 1
	})
	if err == nil {
		t.Error("Cross-peer PSK verification should fail")
	}
}

// TestMalformedHandshakeInit tests handling of malformed init messages
func TestMalformedHandshakeInit(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(42)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}

	// Test 1: Message too short
	shortMsg := make([]byte, HandshakeInitSize-1)
	_, _, _, err := HandleHandshakeInit(shortMsg, peers)
	if err == nil {
		t.Error("Should reject message that's too short")
	}

	// Test 2: Wrong packet type
	wrongTypeMsg := make([]byte, HandshakeInitSize)
	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeData, // Wrong type
		PeerID:  peerID,
		Flags:   0,
	}
	wire.EncodeTunnelHeader(header, wrongTypeMsg)
	_, _, _, err = HandleHandshakeInit(wrongTypeMsg, peers)
	if err == nil {
		t.Error("Should reject message with wrong packet type")
	}

	// Test 3: Unknown peer ID
	initMsg, _, err := InitiateHandshake(999, psk)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}
	_, _, _, err = HandleHandshakeInit(initMsg, peers)
	if err == nil {
		t.Error("Should reject message from unknown peer")
	}

	// Test 4: Corrupted HMAC
	validMsg, _, err := InitiateHandshake(peerID, psk)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}
	corruptedMsg := make([]byte, len(validMsg))
	copy(corruptedMsg, validMsg)
	// Corrupt the HMAC
	corruptedMsg[HandshakeInitSize-1] ^= 0xFF
	_, _, _, err = HandleHandshakeInit(corruptedMsg, peers)
	if err == nil {
		t.Error("Should reject message with corrupted HMAC")
	}
}

// TestMalformedHandshakeResp tests handling of malformed response messages
func TestMalformedHandshakeResp(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])
	var clientNonce [32]byte
	rand.Read(clientNonce[:])

	// Test 1: Message too short
	shortMsg := make([]byte, HandshakeRespSize-1)
	_, err := HandleHandshakeResp(shortMsg, psk, clientNonce)
	if err == nil {
		t.Error("Should reject response that's too short")
	}

	// Test 2: Wrong packet type
	wrongTypeMsg := make([]byte, HandshakeRespSize)
	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeHandshakeInit, // Wrong type
		PeerID:  42,
		Flags:   0,
	}
	wire.EncodeTunnelHeader(header, wrongTypeMsg)
	_, err = HandleHandshakeResp(wrongTypeMsg, psk, clientNonce)
	if err == nil {
		t.Error("Should reject response with wrong packet type")
	}

	// Test 3: Corrupted HMAC in response
	peerID := uint16(42)
	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}
	initMsg, nonce, err := InitiateHandshake(peerID, psk)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}
	_, respMsg, _, err := HandleHandshakeInit(initMsg, peers)
	if err != nil {
		t.Fatalf("HandleHandshakeInit failed: %v", err)
	}

	// Corrupt the response HMAC
	corruptedResp := make([]byte, len(respMsg))
	copy(corruptedResp, respMsg)
	corruptedResp[HandshakeRespSize-1] ^= 0xFF
	_, err = HandleHandshakeResp(corruptedResp, psk, nonce)
	if err == nil {
		t.Error("Should reject response with corrupted HMAC")
	}
}

// TestReplayAttackPrevention tests that different nonces are used each time
func TestReplayAttackPrevention(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(42)

	// Generate multiple handshake init messages
	nonces := make(map[[32]byte]bool)
	for i := 0; i < 10; i++ {
		_, nonce, err := InitiateHandshake(peerID, psk)
		if err != nil {
			t.Fatalf("InitiateHandshake failed: %v", err)
		}

		// Check if we've seen this nonce before
		if nonces[nonce] {
			t.Error("Nonce reused! This allows replay attacks")
		}
		nonces[nonce] = true
	}

	if len(nonces) != 10 {
		t.Errorf("Expected 10 unique nonces, got %d", len(nonces))
	}
}

// TestHandshakeHelperFunction tests the complete PerformHandshake helper
func TestHandshakeHelperFunction(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(123)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}

	c2sKey, s2cKey, authKey, err := PerformHandshake(peerID, psk, peers)
	if err != nil {
		t.Fatalf("PerformHandshake failed: %v", err)
	}

	// Verify keys are different
	if bytes.Equal(c2sKey[:], s2cKey[:]) {
		t.Error("c2s and s2c keys should be different")
	}
	if bytes.Equal(c2sKey[:], authKey[:]) {
		t.Error("c2s and auth keys should be different")
	}
	if bytes.Equal(s2cKey[:], authKey[:]) {
		t.Error("s2c and auth keys should be different")
	}

	// Verify keys are not all zeros
	var zeroKey [32]byte
	if bytes.Equal(c2sKey[:], zeroKey[:]) {
		t.Error("c2s key should not be all zeros")
	}
	if bytes.Equal(s2cKey[:], zeroKey[:]) {
		t.Error("s2c key should not be all zeros")
	}
	if bytes.Equal(authKey[:], zeroKey[:]) {
		t.Error("auth key should not be all zeros")
	}
}

// TestUtilityFunctions tests the utility parsing functions
func TestUtilityFunctions(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(999)

	initMsg, clientNonce, err := InitiateHandshake(peerID, psk)
	if err != nil {
		t.Fatalf("InitiateHandshake failed: %v", err)
	}

	// Test ParsePeerID
	extractedID, err := ParsePeerID(initMsg)
	if err != nil {
		t.Errorf("ParsePeerID failed: %v", err)
	}
	if extractedID != peerID {
		t.Errorf("ParsePeerID: got %d, want %d", extractedID, peerID)
	}

	// Test ParseMessageType
	msgType, err := ParseMessageType(initMsg)
	if err != nil {
		t.Errorf("ParseMessageType failed: %v", err)
	}
	if msgType != wire.TypeHandshakeInit {
		t.Errorf("ParseMessageType: got %d, want %d", msgType, wire.TypeHandshakeInit)
	}

	// Test ExtractNonce
	extractedNonce, err := ExtractNonce(initMsg)
	if err != nil {
		t.Errorf("ExtractNonce failed: %v", err)
	}
	if !bytes.Equal(extractedNonce[:], clientNonce[:]) {
		t.Error("ExtractNonce: nonce mismatch")
	}

	// Test ValidateHandshakeMessage
	err = ValidateHandshakeMessage(initMsg, wire.TypeHandshakeInit)
	if err != nil {
		t.Errorf("ValidateHandshakeMessage failed: %v", err)
	}

	err = ValidateHandshakeMessage(initMsg, wire.TypeHandshakeResp)
	if err == nil {
		t.Error("ValidateHandshakeMessage should fail with wrong expected type")
	}

	// Test with message too small
	shortMsg := make([]byte, 2)
	_, err = ParsePeerID(shortMsg)
	if err == nil {
		t.Error("ParsePeerID should fail with short message")
	}
}

// TestHandshakeMessageSizes tests that message sizes are correct
func TestHandshakeMessageSizes(t *testing.T) {
	expectedInitSize := wire.TunnelHeaderSize + NonceSize + HMACSize
	if HandshakeInitSize != expectedInitSize {
		t.Errorf("HandshakeInitSize wrong: got %d, want %d", HandshakeInitSize, expectedInitSize)
	}

	expectedRespSize := wire.TunnelHeaderSize + NonceSize + HMACSize
	if HandshakeRespSize != expectedRespSize {
		t.Errorf("HandshakeRespSize wrong: got %d, want %d", HandshakeRespSize, expectedRespSize)
	}

	// Verify constant values
	if NonceSize != 32 {
		t.Errorf("NonceSize should be 32, got %d", NonceSize)
	}
	if HMACSize != 32 {
		t.Errorf("HMACSize should be 32 (SHA256), got %d", HMACSize)
	}
}

// TestConcurrentHandshakes tests thread safety with concurrent handshakes
func TestConcurrentHandshakes(t *testing.T) {
	var psk [32]byte
	rand.Read(psk[:])

	peers := make(map[uint16]*Peer)
	for i := uint16(0); i < 10; i++ {
		peers[i] = &Peer{ID: i, PSK: psk}
	}

	// Run 10 concurrent handshakes
	done := make(chan error, 10)
	for i := uint16(0); i < 10; i++ {
		go func(peerID uint16) {
			_, _, _, err := PerformHandshake(peerID, psk, peers)
			done <- err
		}(i)
	}

	// Wait for all to complete
	for i := 0; i < 10; i++ {
		if err := <-done; err != nil {
			t.Errorf("Concurrent handshake %d failed: %v", i, err)
		}
	}
}

// BenchmarkInitiateHandshake benchmarks handshake initiation
func BenchmarkInitiateHandshake(b *testing.B) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(42)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = InitiateHandshake(peerID, psk)
	}
}

// BenchmarkHandleHandshakeInit benchmarks server-side init handling
func BenchmarkHandleHandshakeInit(b *testing.B) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(42)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}

	initMsg, _, _ := InitiateHandshake(peerID, psk)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = HandleHandshakeInit(initMsg, peers)
	}
}

// BenchmarkHandleHandshakeResp benchmarks client-side response handling
func BenchmarkHandleHandshakeResp(b *testing.B) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(42)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}

	initMsg, clientNonce, _ := InitiateHandshake(peerID, psk)
	_, respMsg, _, _ := HandleHandshakeInit(initMsg, peers)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = HandleHandshakeResp(respMsg, psk, clientNonce)
	}
}

// BenchmarkFullHandshake benchmarks a complete handshake flow
func BenchmarkFullHandshake(b *testing.B) {
	var psk [32]byte
	rand.Read(psk[:])
	peerID := uint16(42)

	peers := map[uint16]*Peer{
		peerID: {ID: peerID, PSK: psk},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = PerformHandshake(peerID, psk, peers)
	}
}
