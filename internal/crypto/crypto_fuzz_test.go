package crypto

import (
	"testing"
)

func FuzzAEADCipher(f *testing.F) {
	// Seed with valid data
	f.Add([]byte("hello world"), uint64(0))
	f.Add([]byte(""), uint64(1))
	f.Add(make([]byte, 1500), uint64(100))
	
	f.Fuzz(func(t *testing.T, plaintext []byte, counter uint64) {
		// Create a test key
		var key [32]byte
		for i := range key {
			key[i] = byte(i)
		}
		
		cipher, err := NewAEADCipher(key, [4]byte{'T', 'E', 'S', 'T'})
		if err != nil {
			t.Fatal(err)
		}
		
		// Encrypt
		ciphertext, err := cipher.Seal(counter, nil, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		
		// Decrypt
		decrypted, err := cipher.Open(counter, nil, ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		
		// Verify
		if len(decrypted) != len(plaintext) {
			t.Errorf("Length mismatch: got %d, want %d", len(decrypted), len(plaintext))
		}
		
		for i := range plaintext {
			if decrypted[i] != plaintext[i] {
				t.Errorf("Data mismatch at index %d: got %x, want %x", i, decrypted[i], plaintext[i])
				break
			}
		}
	})
}

func FuzzAEADCipherOpen(f *testing.F) {
	// Create a test cipher
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	
	cipher, err := NewAEADCipher(key, [4]byte{'T', 'E', 'S', 'T'})
	if err != nil {
		f.Fatal(err)
	}
	
	// Seed with valid ciphertext
	validCiphertext, _ := cipher.Seal(0, nil, []byte("test"))
	f.Add(validCiphertext, uint64(0))
	
	// Seed with invalid data
	f.Add([]byte("invalid"), uint64(0))
	f.Add([]byte{}, uint64(1))
	
	f.Fuzz(func(t *testing.T, ciphertext []byte, counter uint64) {
		// Should not panic on any input
		_, err := cipher.Open(counter, nil, ciphertext)
		// Error is expected for invalid ciphertext
		_ = err
	})
}

func FuzzDeriveKeys(f *testing.F) {
	// Seed with various salts
	f.Add([]byte("test salt"))
	f.Add([]byte(""))
	f.Add(make([]byte, 64))
	f.Add(make([]byte, 32))
	
	f.Fuzz(func(t *testing.T, salt []byte) {
		var psk [32]byte
		for i := range psk {
			psk[i] = byte(i)
		}
		
		// Should not panic on any salt
		c2s, s2c, auth, err := DeriveKeys(psk, salt)
		if err != nil {
			t.Fatal(err)
		}
		
		// Keys should be different
		if c2s == s2c {
			t.Error("Client-to-server and server-to-client keys should be different")
		}
		if c2s == auth {
			t.Error("Encryption and auth keys should be different")
		}
		if s2c == auth {
			t.Error("Encryption and auth keys should be different")
		}
	})
}

func FuzzComputeHMAC(f *testing.F) {
	// Seed with various inputs
	f.Add([]byte("key"), []byte("data"))
	f.Add([]byte(""), []byte(""))
	f.Add(make([]byte, 32), make([]byte, 1500))
	
	f.Fuzz(func(t *testing.T, key, data []byte) {
		// Should not panic on any input
		mac := ComputeHMAC(key, data)
		
		// MAC should always be 32 bytes (SHA256)
		if len(mac) != 32 {
			t.Errorf("HMAC length should be 32, got %d", len(mac))
		}
		
		// Computing again should give same result
		mac2 := ComputeHMAC(key, data)
		if len(mac) != len(mac2) {
			t.Error("HMAC length mismatch")
		}
		for i := range mac {
			if mac[i] != mac2[i] {
				t.Error("HMAC should be deterministic")
				break
			}
		}
	})
}
