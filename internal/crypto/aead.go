package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

// AEADCipher provides AES-256-GCM authenticated encryption with a directional nonce.
type AEADCipher struct {
	aead           cipher.AEAD
	directionPrefix [4]byte
	key            [32]byte
}

// NewAEADCipher creates a new AEADCipher with the given key and direction prefix.
// The direction prefix ensures that client-to-server and server-to-client
// nonces are distinct even with the same counter values.
func NewAEADCipher(key [32]byte, directionPrefix [4]byte) (*AEADCipher, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	return &AEADCipher{
		aead:           aead,
		directionPrefix: directionPrefix,
		key:            key,
	}, nil
}

// Seal encrypts and authenticates plaintext with the given counter and additional data.
// The nonce is constructed as: [directionPrefix:4B | counter:8B]
func (c *AEADCipher) Seal(counter uint64, aad, plaintext []byte) ([]byte, error) {
	nonce := c.makeNonce(counter)
	ciphertext := c.aead.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nil
}

// Open decrypts and verifies ciphertext with the given counter and additional data.
// Returns an error if authentication fails.
func (c *AEADCipher) Open(counter uint64, aad, ciphertext []byte) ([]byte, error) {
	nonce := c.makeNonce(counter)
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	return plaintext, nil
}

// makeNonce constructs a 12-byte nonce from the direction prefix and counter.
// Format: [directionPrefix:4B | counter:8B]
func (c *AEADCipher) makeNonce(counter uint64) []byte {
	nonce := make([]byte, 12)
	copy(nonce[0:4], c.directionPrefix[:])
	binary.BigEndian.PutUint64(nonce[4:12], counter)
	return nonce
}

// Rekey creates a new AEADCipher with a new key, preserving the direction prefix.
// This supports key rotation for forward secrecy.
func (c *AEADCipher) Rekey(newKey [32]byte) (*AEADCipher, error) {
	return NewAEADCipher(newKey, c.directionPrefix)
}

// ShouldRekey returns true if the counter is approaching the safe limit.
// AES-GCM should not encrypt more than 2^32 messages with the same key.
func (c *AEADCipher) ShouldRekey(counter uint64) bool {
	// Rekey at 2^31 to stay well below the 2^32 limit
	const rekeyThreshold uint64 = 1 << 31
	return counter >= rekeyThreshold
}

// NewAEAD creates a cipher.AEAD from a 32-byte key
// This is a convenience function for compatibility with session management
func NewAEAD(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	return aead, nil
}
