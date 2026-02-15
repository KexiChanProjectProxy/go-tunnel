package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DeriveKeys derives session keys from a pre-shared key and salt using HKDF-SHA256.
// Returns client-to-server key, server-to-client key, and authentication key.
func DeriveKeys(psk [32]byte, salt []byte) (c2sKey, s2cKey, authKey [32]byte, err error) {
	// Create HKDF reader with SHA256
	hkdfReader := hkdf.New(sha256.New, psk[:], salt, []byte("go-tunnel-v1"))

	// Derive client-to-server encryption key
	if _, err := io.ReadFull(hkdfReader, c2sKey[:]); err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("failed to derive c2s key: %w", err)
	}

	// Derive server-to-client encryption key
	if _, err := io.ReadFull(hkdfReader, s2cKey[:]); err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("failed to derive s2c key: %w", err)
	}

	// Derive authentication key
	if _, err := io.ReadFull(hkdfReader, authKey[:]); err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, fmt.Errorf("failed to derive auth key: %w", err)
	}

	return c2sKey, s2cKey, authKey, nil
}

// ComputeHMAC computes HMAC-SHA256 of data with the given key
func ComputeHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
