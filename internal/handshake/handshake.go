package handshake

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"go-tunnel/internal/crypto"
	"go-tunnel/internal/wire"
)

const (
	// HandshakeInit message layout: TunnelHeader(4B) | ClientNonce(32B) | HMAC(32B) = 68 bytes
	HandshakeInitSize = wire.TunnelHeaderSize + 32 + 32

	// HandshakeResp message layout: TunnelHeader(4B) | ServerNonce(32B) | HMAC(32B) = 68 bytes
	HandshakeRespSize = wire.TunnelHeaderSize + 32 + 32

	// Nonce size in bytes
	NonceSize = 32

	// HMAC size in bytes (SHA256)
	HMACSize = 32
)

// Peer represents a minimal peer structure for handshake purposes
type Peer struct {
	ID  uint16
	PSK [32]byte
}

// InitiateHandshake creates a handshake initiation message
// Returns the encoded message and the client nonce for later verification
func InitiateHandshake(peerID uint16, psk [32]byte) (initMsg []byte, clientNonce [32]byte, err error) {
	// Generate random 32-byte client nonce
	if _, err := rand.Read(clientNonce[:]); err != nil {
		return nil, [32]byte{}, fmt.Errorf("failed to generate client nonce: %w", err)
	}

	// Compute HMAC-SHA256(psk, clientNonce)
	mac := hmac.New(sha256.New, psk[:])
	mac.Write(clientNonce[:])
	hmacTag := mac.Sum(nil)

	// Encode HandshakeInit message
	initMsg = make([]byte, HandshakeInitSize)

	// Encode tunnel header
	header := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeHandshakeInit,
		PeerID:  peerID,
		Flags:   0,
	}
	if err := wire.EncodeTunnelHeader(header, initMsg[0:wire.TunnelHeaderSize]); err != nil {
		return nil, [32]byte{}, fmt.Errorf("failed to encode tunnel header: %w", err)
	}

	// Copy client nonce
	copy(initMsg[wire.TunnelHeaderSize:wire.TunnelHeaderSize+NonceSize], clientNonce[:])

	// Copy HMAC tag
	copy(initMsg[wire.TunnelHeaderSize+NonceSize:], hmacTag)

	return initMsg, clientNonce, nil
}

// HandleHandshakeInit processes a handshake init message from a client
// Returns the peer ID, response message, and salt for key derivation
func HandleHandshakeInit(initMsg []byte, peers map[uint16]*Peer) (peerID uint16, respMsg []byte, salt []byte, err error) {
	// Validate message size
	if len(initMsg) < HandshakeInitSize {
		return 0, nil, nil, fmt.Errorf("handshake init message too small: got %d bytes, need %d", len(initMsg), HandshakeInitSize)
	}

	// Parse tunnel header
	header, err := wire.DecodeTunnelHeader(initMsg[0:wire.TunnelHeaderSize])
	if err != nil {
		return 0, nil, nil, fmt.Errorf("failed to decode tunnel header: %w", err)
	}

	// Validate packet type
	if header.Type != wire.TypeHandshakeInit {
		return 0, nil, nil, fmt.Errorf("invalid packet type: got %d, expected %d", header.Type, wire.TypeHandshakeInit)
	}

	peerID = header.PeerID

	// Lookup peer
	peer, ok := peers[peerID]
	if !ok {
		return 0, nil, nil, fmt.Errorf("unknown peer ID: %d", peerID)
	}

	// Extract client nonce
	var clientNonce [32]byte
	copy(clientNonce[:], initMsg[wire.TunnelHeaderSize:wire.TunnelHeaderSize+NonceSize])

	// Extract and verify HMAC
	receivedHMAC := initMsg[wire.TunnelHeaderSize+NonceSize : wire.TunnelHeaderSize+NonceSize+HMACSize]
	mac := hmac.New(sha256.New, peer.PSK[:])
	mac.Write(clientNonce[:])
	expectedHMAC := mac.Sum(nil)

	if !hmac.Equal(receivedHMAC, expectedHMAC) {
		return 0, nil, nil, fmt.Errorf("HMAC verification failed for peer %d", peerID)
	}

	// Generate random 32-byte server nonce
	var serverNonce [32]byte
	if _, err := rand.Read(serverNonce[:]); err != nil {
		return 0, nil, nil, fmt.Errorf("failed to generate server nonce: %w", err)
	}

	// Compute response HMAC-SHA256(psk, clientNonce||serverNonce)
	mac = hmac.New(sha256.New, peer.PSK[:])
	mac.Write(clientNonce[:])
	mac.Write(serverNonce[:])
	respHMAC := mac.Sum(nil)

	// Encode HandshakeResp message
	respMsg = make([]byte, HandshakeRespSize)

	// Encode tunnel header
	respHeader := &wire.TunnelHeader{
		Version: 1,
		Type:    wire.TypeHandshakeResp,
		PeerID:  peerID,
		Flags:   0,
	}
	if err := wire.EncodeTunnelHeader(respHeader, respMsg[0:wire.TunnelHeaderSize]); err != nil {
		return 0, nil, nil, fmt.Errorf("failed to encode response tunnel header: %w", err)
	}

	// Copy server nonce
	copy(respMsg[wire.TunnelHeaderSize:wire.TunnelHeaderSize+NonceSize], serverNonce[:])

	// Copy HMAC tag
	copy(respMsg[wire.TunnelHeaderSize+NonceSize:], respHMAC)

	// Create salt = clientNonce||serverNonce
	salt = make([]byte, NonceSize*2)
	copy(salt[0:NonceSize], clientNonce[:])
	copy(salt[NonceSize:], serverNonce[:])

	return peerID, respMsg, salt, nil
}

// HandleHandshakeResp processes a handshake response message from the server
// Returns the salt for key derivation
func HandleHandshakeResp(respMsg []byte, psk [32]byte, clientNonce [32]byte) (salt []byte, err error) {
	// Validate message size
	if len(respMsg) < HandshakeRespSize {
		return nil, fmt.Errorf("handshake response message too small: got %d bytes, need %d", len(respMsg), HandshakeRespSize)
	}

	// Parse tunnel header
	header, err := wire.DecodeTunnelHeader(respMsg[0:wire.TunnelHeaderSize])
	if err != nil {
		return nil, fmt.Errorf("failed to decode tunnel header: %w", err)
	}

	// Validate packet type
	if header.Type != wire.TypeHandshakeResp {
		return nil, fmt.Errorf("invalid packet type: got %d, expected %d", header.Type, wire.TypeHandshakeResp)
	}

	// Extract server nonce
	var serverNonce [32]byte
	copy(serverNonce[:], respMsg[wire.TunnelHeaderSize:wire.TunnelHeaderSize+NonceSize])

	// Extract and verify HMAC
	receivedHMAC := respMsg[wire.TunnelHeaderSize+NonceSize : wire.TunnelHeaderSize+NonceSize+HMACSize]
	mac := hmac.New(sha256.New, psk[:])
	mac.Write(clientNonce[:])
	mac.Write(serverNonce[:])
	expectedHMAC := mac.Sum(nil)

	if !hmac.Equal(receivedHMAC, expectedHMAC) {
		return nil, fmt.Errorf("HMAC verification failed")
	}

	// Create salt = clientNonce||serverNonce
	salt = make([]byte, NonceSize*2)
	copy(salt[0:NonceSize], clientNonce[:])
	copy(salt[NonceSize:], serverNonce[:])

	return salt, nil
}

// PerformHandshake executes a complete handshake and returns the derived session keys
// This is a helper function that combines all handshake steps
func PerformHandshake(clientPeerID uint16, clientPSK [32]byte, peers map[uint16]*Peer) (
	c2sKey, s2cKey, authKey [32]byte, err error) {

	// Step 1: Client initiates handshake
	initMsg, clientNonce, err := InitiateHandshake(clientPeerID, clientPSK)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("initiate handshake failed: %w", err)
	}

	// Step 2: Server handles init and creates response
	peerID, respMsg, serverSalt, err := HandleHandshakeInit(initMsg, peers)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("handle handshake init failed: %w", err)
	}

	if peerID != clientPeerID {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("peer ID mismatch: got %d, expected %d", peerID, clientPeerID)
	}

	// Step 3: Client handles response
	clientSalt, err := HandleHandshakeResp(respMsg, clientPSK, clientNonce)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("handle handshake response failed: %w", err)
	}

	// Step 4: Verify both sides computed the same salt
	if len(serverSalt) != len(clientSalt) {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("salt length mismatch")
	}
	for i := range serverSalt {
		if serverSalt[i] != clientSalt[i] {
			return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("salt mismatch at byte %d", i)
		}
	}

	// Step 5: Derive session keys
	c2sKey, s2cKey, authKey, err = crypto.DeriveKeys(clientPSK, clientSalt)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("key derivation failed: %w", err)
	}

	return c2sKey, s2cKey, authKey, nil
}

// ParsePeerID is a utility function to extract the peer ID from any message
func ParsePeerID(msg []byte) (uint16, error) {
	if len(msg) < wire.TunnelHeaderSize {
		return 0, fmt.Errorf("message too small: got %d bytes, need at least %d", len(msg), wire.TunnelHeaderSize)
	}

	header, err := wire.DecodeTunnelHeader(msg[0:wire.TunnelHeaderSize])
	if err != nil {
		return 0, err
	}

	return header.PeerID, nil
}

// ParseMessageType is a utility function to extract the message type from any message
func ParseMessageType(msg []byte) (uint8, error) {
	if len(msg) < wire.TunnelHeaderSize {
		return 0, fmt.Errorf("message too small: got %d bytes, need at least %d", len(msg), wire.TunnelHeaderSize)
	}

	header, err := wire.DecodeTunnelHeader(msg[0:wire.TunnelHeaderSize])
	if err != nil {
		return 0, err
	}

	return header.Type, nil
}

// ExtractNonce extracts the nonce from a handshake message (works for both init and resp)
func ExtractNonce(msg []byte) ([32]byte, error) {
	var nonce [32]byte

	if len(msg) < wire.TunnelHeaderSize+NonceSize {
		return nonce, fmt.Errorf("message too small to contain nonce")
	}

	copy(nonce[:], msg[wire.TunnelHeaderSize:wire.TunnelHeaderSize+NonceSize])
	return nonce, nil
}

// ValidateHandshakeMessage performs basic validation on a handshake message
func ValidateHandshakeMessage(msg []byte, expectedType uint8) error {
	if len(msg) < HandshakeInitSize {
		return fmt.Errorf("message too small: got %d bytes", len(msg))
	}

	header, err := wire.DecodeTunnelHeader(msg[0:wire.TunnelHeaderSize])
	if err != nil {
		return fmt.Errorf("failed to decode header: %w", err)
	}

	if header.Type != expectedType {
		return fmt.Errorf("wrong message type: got %d, expected %d", header.Type, expectedType)
	}

	if header.Version != 1 {
		return fmt.Errorf("unsupported protocol version: %d", header.Version)
	}

	return nil
}
