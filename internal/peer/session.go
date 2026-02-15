package peer

import (
	"crypto/hmac"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"go-tunnel/internal/crypto"
)

// RekeyState represents the state of a peer's rekeying process
type RekeyState int

const (
	RekeyStateActive RekeyState = iota
	RekeyStatePending
	RekeyStateInProgress
)

// String returns the string representation of a RekeyState
func (s RekeyState) String() string {
	switch s {
	case RekeyStateActive:
		return "Active"
	case RekeyStatePending:
		return "Pending"
	case RekeyStateInProgress:
		return "InProgress"
	default:
		return "Unknown"
	}
}

// SessionKeys holds the cryptographic keys for a peer session
type SessionKeys struct {
	mu sync.RWMutex

	// Current active keys
	sendKey    [32]byte
	recvKey    [32]byte
	authKey    [32]byte
	sendCipher cipher.AEAD
	recvCipher cipher.AEAD

	// Pending keys during rekey
	nextSendKey    [32]byte
	nextRecvKey    [32]byte
	nextAuthKey    [32]byte
	nextSendCipher cipher.AEAD
	nextRecvCipher cipher.AEAD

	// Rekey management
	rekeyState      RekeyState
	rekeyInitiated  time.Time
	rekeyNonce      [32]byte
	lastRekeyTime   time.Time
	rekeyInterval   time.Duration
	messagesSent    uint64
	messagesRecv    uint64
	bytesSent       uint64
	bytesRecv       uint64

	// Counters for replay protection
	sendCounter uint64
	recvCounter uint64
}

// NewSessionKeys creates a new session key manager
func NewSessionKeys(sendKey, recvKey, authKey [32]byte, rekeyInterval time.Duration) (*SessionKeys, error) {
	sk := &SessionKeys{
		sendKey:       sendKey,
		recvKey:       recvKey,
		authKey:       authKey,
		rekeyState:    RekeyStateActive,
		lastRekeyTime: time.Now(),
		rekeyInterval: rekeyInterval,
		sendCounter:   0,
		recvCounter:   0,
	}

	// Initialize ciphers
	sendCipher, err := crypto.NewAEAD(sendKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create send cipher: %w", err)
	}
	sk.sendCipher = sendCipher

	recvCipher, err := crypto.NewAEAD(recvKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create recv cipher: %w", err)
	}
	sk.recvCipher = recvCipher

	return sk, nil
}

// GetSendCipher returns the current sending cipher (thread-safe)
func (sk *SessionKeys) GetSendCipher() cipher.AEAD {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.sendCipher
}

// GetRecvCipher returns the current receiving cipher (thread-safe)
func (sk *SessionKeys) GetRecvCipher() cipher.AEAD {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.recvCipher
}

// GetSendCounter returns the next send counter and increments it (thread-safe)
func (sk *SessionKeys) GetSendCounter() uint64 {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	counter := sk.sendCounter
	sk.sendCounter++
	return counter
}

// GetRecvCounter returns the current receive counter (thread-safe)
func (sk *SessionKeys) GetRecvCounter() uint64 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.recvCounter
}

// UpdateRecvCounter updates the receive counter (thread-safe)
func (sk *SessionKeys) UpdateRecvCounter(counter uint64) {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	if counter > sk.recvCounter {
		sk.recvCounter = counter
	}
}

// UpdateStats updates message and byte counters (thread-safe)
func (sk *SessionKeys) UpdateStats(messagesSent, messagesRecv, bytesSent, bytesRecv uint64) {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.messagesSent += messagesSent
	sk.messagesRecv += messagesRecv
	sk.bytesSent += bytesSent
	sk.bytesRecv += bytesRecv
}

// GetStats returns current session statistics (thread-safe)
func (sk *SessionKeys) GetStats() (messagesSent, messagesRecv, bytesSent, bytesRecv uint64) {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.messagesSent, sk.messagesRecv, sk.bytesSent, sk.bytesRecv
}

// ShouldRekey checks if rekeying should be initiated based on time, messages, or bytes
func (sk *SessionKeys) ShouldRekey(maxMessages, maxBytes uint64) bool {
	sk.mu.RLock()
	defer sk.mu.RUnlock()

	// Don't rekey if already in progress
	if sk.rekeyState != RekeyStateActive {
		return false
	}

	// Check time-based rekey
	if time.Since(sk.lastRekeyTime) >= sk.rekeyInterval {
		return true
	}

	// Check message-based rekey
	if maxMessages > 0 && (sk.messagesSent >= maxMessages || sk.messagesRecv >= maxMessages) {
		return true
	}

	// Check byte-based rekey
	if maxBytes > 0 && (sk.bytesSent >= maxBytes || sk.bytesRecv >= maxBytes) {
		return true
	}

	return false
}

// InitiateRekey starts the rekey process and generates a rekey nonce
func (sk *SessionKeys) InitiateRekey() ([32]byte, error) {
	sk.mu.Lock()
	defer sk.mu.Unlock()

	if sk.rekeyState != RekeyStateActive {
		return [32]byte{}, fmt.Errorf("rekey already in progress")
	}

	// Generate random rekey nonce
	if _, err := rand.Read(sk.rekeyNonce[:]); err != nil {
		return [32]byte{}, fmt.Errorf("failed to generate rekey nonce: %w", err)
	}

	sk.rekeyState = RekeyStatePending
	sk.rekeyInitiated = time.Now()

	return sk.rekeyNonce, nil
}

// PrepareRekeyKeys derives new keys from the rekey nonce and PSK
func (sk *SessionKeys) PrepareRekeyKeys(psk [32]byte, remoteNonce [32]byte, isInitiator bool) error {
	sk.mu.Lock()
	defer sk.mu.Unlock()

	if sk.rekeyState != RekeyStatePending {
		return fmt.Errorf("invalid rekey state: %s", sk.rekeyState)
	}

	// Create salt = localNonce || remoteNonce (order depends on who initiated)
	salt := make([]byte, 64)
	if isInitiator {
		copy(salt[0:32], sk.rekeyNonce[:])
		copy(salt[32:64], remoteNonce[:])
	} else {
		copy(salt[0:32], remoteNonce[:])
		copy(salt[32:64], sk.rekeyNonce[:])
	}

	// Derive new session keys
	c2sKey, s2cKey, authKey, err := crypto.DeriveKeys(psk, salt)
	if err != nil {
		return fmt.Errorf("failed to derive rekey keys: %w", err)
	}

	// Store pending keys (direction depends on who initiated)
	if isInitiator {
		sk.nextSendKey = c2sKey
		sk.nextRecvKey = s2cKey
	} else {
		sk.nextSendKey = s2cKey
		sk.nextRecvKey = c2sKey
	}
	sk.nextAuthKey = authKey

	// Create new ciphers
	sendCipher, err := crypto.NewAEAD(sk.nextSendKey)
	if err != nil {
		return fmt.Errorf("failed to create next send cipher: %w", err)
	}
	sk.nextSendCipher = sendCipher

	recvCipher, err := crypto.NewAEAD(sk.nextRecvKey)
	if err != nil {
		return fmt.Errorf("failed to create next recv cipher: %w", err)
	}
	sk.nextRecvCipher = recvCipher

	sk.rekeyState = RekeyStateInProgress

	return nil
}

// ActivateRekeyKeys atomically switches to the new keys
func (sk *SessionKeys) ActivateRekeyKeys() error {
	sk.mu.Lock()
	defer sk.mu.Unlock()

	if sk.rekeyState != RekeyStateInProgress {
		return fmt.Errorf("invalid rekey state: %s", sk.rekeyState)
	}

	// Atomic switch to new keys
	sk.sendKey = sk.nextSendKey
	sk.recvKey = sk.nextRecvKey
	sk.authKey = sk.nextAuthKey
	sk.sendCipher = sk.nextSendCipher
	sk.recvCipher = sk.nextRecvCipher

	// Reset counters and state
	sk.sendCounter = 0
	sk.recvCounter = 0
	sk.messagesSent = 0
	sk.messagesRecv = 0
	sk.bytesSent = 0
	sk.bytesRecv = 0
	sk.lastRekeyTime = time.Now()
	sk.rekeyState = RekeyStateActive

	// Clear pending keys and nonce
	sk.rekeyNonce = [32]byte{}
	sk.nextSendKey = [32]byte{}
	sk.nextRecvKey = [32]byte{}
	sk.nextAuthKey = [32]byte{}
	sk.nextSendCipher = nil
	sk.nextRecvCipher = nil

	return nil
}

// AbortRekey cancels an in-progress rekey
func (sk *SessionKeys) AbortRekey() {
	sk.mu.Lock()
	defer sk.mu.Unlock()

	sk.rekeyState = RekeyStateActive
	sk.rekeyNonce = [32]byte{}
	sk.nextSendKey = [32]byte{}
	sk.nextRecvKey = [32]byte{}
	sk.nextAuthKey = [32]byte{}
	sk.nextSendCipher = nil
	sk.nextRecvCipher = nil
}

// GetRekeyState returns the current rekey state (thread-safe)
func (sk *SessionKeys) GetRekeyState() RekeyState {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.rekeyState
}

// GetRekeyNonce returns the current rekey nonce (thread-safe)
func (sk *SessionKeys) GetRekeyNonce() [32]byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.rekeyNonce
}

// GetAuthKey returns the current auth key (thread-safe)
func (sk *SessionKeys) GetAuthKey() [32]byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	return sk.authKey
}

// RekeyMessage represents a rekey protocol message
type RekeyMessage struct {
	Nonce [32]byte
	HMAC  [32]byte
}

// EncodeRekeyMessage encodes a rekey message
func EncodeRekeyMessage(nonce, authKey [32]byte) []byte {
	msg := make([]byte, 64)
	copy(msg[0:32], nonce[:])

	// Compute HMAC of nonce with auth key
	mac := crypto.ComputeHMAC(authKey[:], nonce[:])
	copy(msg[32:64], mac)

	return msg
}

// DecodeRekeyMessage decodes and verifies a rekey message
func DecodeRekeyMessage(msg []byte, authKey [32]byte) ([32]byte, error) {
	if len(msg) < 64 {
		return [32]byte{}, fmt.Errorf("rekey message too short: %d bytes", len(msg))
	}

	var nonce [32]byte
	copy(nonce[:], msg[0:32])

	receivedMAC := msg[32:64]

	// Verify HMAC using constant-time comparison
	expectedMAC := crypto.ComputeHMAC(authKey[:], nonce[:])
	if !hmac.Equal(receivedMAC, expectedMAC) {
		return [32]byte{}, fmt.Errorf("rekey HMAC verification failed")
	}

	return nonce, nil
}

// KeepaliveManager handles keepalive packet sending
type KeepaliveManager struct {
	mu            sync.RWMutex
	interval      time.Duration
	lastKeepalive time.Time
	enabled       bool
}

// NewKeepaliveManager creates a new keepalive manager
func NewKeepaliveManager(interval time.Duration) *KeepaliveManager {
	return &KeepaliveManager{
		interval:      interval,
		lastKeepalive: time.Now(),
		enabled:       interval > 0,
	}
}

// ShouldSendKeepalive checks if it's time to send a keepalive
func (km *KeepaliveManager) ShouldSendKeepalive(lastSend time.Time) bool {
	km.mu.RLock()
	defer km.mu.RUnlock()

	if !km.enabled || km.interval == 0 {
		return false
	}

	return time.Since(lastSend) >= km.interval
}

// MarkKeepaliveSent updates the last keepalive timestamp
func (km *KeepaliveManager) MarkKeepaliveSent() {
	km.mu.Lock()
	defer km.mu.Unlock()
	km.lastKeepalive = time.Now()
}

// GetInterval returns the keepalive interval (thread-safe)
func (km *KeepaliveManager) GetInterval() time.Duration {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return km.interval
}

// SetInterval updates the keepalive interval (thread-safe)
func (km *KeepaliveManager) SetInterval(interval time.Duration) {
	km.mu.Lock()
	defer km.mu.Unlock()
	km.interval = interval
	km.enabled = interval > 0
}

// IsEnabled returns whether keepalive is enabled (thread-safe)
func (km *KeepaliveManager) IsEnabled() bool {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return km.enabled
}

// EncodeKeepalivePacket creates a keepalive packet with timestamp
func EncodeKeepalivePacket() []byte {
	packet := make([]byte, 8)
	timestamp := time.Now().UnixNano()
	binary.BigEndian.PutUint64(packet, uint64(timestamp))
	return packet
}

// DecodeKeepalivePacket decodes a keepalive packet and returns the timestamp
func DecodeKeepalivePacket(packet []byte) (time.Time, error) {
	if len(packet) < 8 {
		return time.Time{}, fmt.Errorf("keepalive packet too short: %d bytes", len(packet))
	}

	timestamp := int64(binary.BigEndian.Uint64(packet[0:8]))
	return time.Unix(0, timestamp), nil
}
