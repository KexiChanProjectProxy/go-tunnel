package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestDeriveKeys tests key derivation with different PSKs and salts
func TestDeriveKeys(t *testing.T) {
	// Test case 1: Basic key derivation
	var psk [32]byte
	copy(psk[:], "test-pre-shared-key-12345678901")
	salt := []byte("test-salt")

	c2s1, s2c1, auth1, err := DeriveKeys(psk, salt)
	if err != nil {
		t.Fatalf("DeriveKeys failed: %v", err)
	}

	// Keys should be different from each other
	if bytes.Equal(c2s1[:], s2c1[:]) {
		t.Error("c2s and s2c keys are identical")
	}
	if bytes.Equal(c2s1[:], auth1[:]) {
		t.Error("c2s and auth keys are identical")
	}
	if bytes.Equal(s2c1[:], auth1[:]) {
		t.Error("s2c and auth keys are identical")
	}

	// Test case 2: Same PSK, different salt -> different keys
	salt2 := []byte("different-salt")
	c2s2, s2c2, auth2, err := DeriveKeys(psk, salt2)
	if err != nil {
		t.Fatalf("DeriveKeys with different salt failed: %v", err)
	}

	if bytes.Equal(c2s1[:], c2s2[:]) {
		t.Error("c2s keys are identical with different salts")
	}
	if bytes.Equal(s2c1[:], s2c2[:]) {
		t.Error("s2c keys are identical with different salts")
	}
	if bytes.Equal(auth1[:], auth2[:]) {
		t.Error("auth keys are identical with different salts")
	}

	// Test case 3: Different PSK, same salt -> different keys
	var psk2 [32]byte
	copy(psk2[:], "different-pre-shared-key-1234567")
	c2s3, s2c3, auth3, err := DeriveKeys(psk2, salt)
	if err != nil {
		t.Fatalf("DeriveKeys with different PSK failed: %v", err)
	}

	if bytes.Equal(c2s1[:], c2s3[:]) {
		t.Error("c2s keys are identical with different PSKs")
	}
	if bytes.Equal(s2c1[:], s2c3[:]) {
		t.Error("s2c keys are identical with different PSKs")
	}
	if bytes.Equal(auth1[:], auth3[:]) {
		t.Error("auth keys are identical with different PSKs")
	}

	// Test case 4: Deterministic - same inputs produce same outputs
	c2s4, s2c4, auth4, err := DeriveKeys(psk, salt)
	if err != nil {
		t.Fatalf("DeriveKeys determinism test failed: %v", err)
	}

	if !bytes.Equal(c2s1[:], c2s4[:]) {
		t.Error("c2s keys are not deterministic")
	}
	if !bytes.Equal(s2c1[:], s2c4[:]) {
		t.Error("s2c keys are not deterministic")
	}
	if !bytes.Equal(auth1[:], auth4[:]) {
		t.Error("auth keys are not deterministic")
	}
}

// TestAEADSealOpen tests basic seal/open round-trip
func TestAEADSealOpen(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher, err := NewAEADCipher(key, dirPrefix)
	if err != nil {
		t.Fatalf("NewAEADCipher failed: %v", err)
	}

	plaintext := []byte("Hello, World! This is a test message.")
	aad := []byte("additional-authenticated-data")
	counter := uint64(42)

	// Seal the plaintext
	ciphertext, err := cipher.Seal(counter, aad, plaintext)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	// Ciphertext should be longer due to authentication tag
	if len(ciphertext) <= len(plaintext) {
		t.Error("Ciphertext should be longer than plaintext")
	}

	// Open the ciphertext
	decrypted, err := cipher.Open(counter, aad, ciphertext)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	// Verify round-trip
	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("Decrypted text doesn't match original.\nGot:  %s\nWant: %s", decrypted, plaintext)
	}
}

// TestAEADWrongKey tests that wrong key is rejected
func TestAEADWrongKey(t *testing.T) {
	var key1, key2 [32]byte
	if _, err := rand.Read(key1[:]); err != nil {
		t.Fatalf("Failed to generate key1: %v", err)
	}
	if _, err := rand.Read(key2[:]); err != nil {
		t.Fatalf("Failed to generate key2: %v", err)
	}

	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher1, _ := NewAEADCipher(key1, dirPrefix)
	cipher2, _ := NewAEADCipher(key2, dirPrefix)

	plaintext := []byte("Secret message")
	aad := []byte("aad")
	counter := uint64(1)

	// Encrypt with key1
	ciphertext, _ := cipher1.Seal(counter, aad, plaintext)

	// Try to decrypt with key2 (should fail)
	_, err := cipher2.Open(counter, aad, ciphertext)
	if err == nil {
		t.Error("Open with wrong key should have failed")
	}
}

// TestAEADWrongAAD tests that wrong AAD is rejected
func TestAEADWrongAAD(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher, _ := NewAEADCipher(key, dirPrefix)

	plaintext := []byte("Secret message")
	aad1 := []byte("correct-aad")
	aad2 := []byte("wrong-aad")
	counter := uint64(1)

	// Encrypt with aad1
	ciphertext, _ := cipher.Seal(counter, aad1, plaintext)

	// Try to decrypt with aad2 (should fail)
	_, err := cipher.Open(counter, aad2, ciphertext)
	if err == nil {
		t.Error("Open with wrong AAD should have failed")
	}

	// Decrypt with correct AAD (should succeed)
	_, err = cipher.Open(counter, aad1, ciphertext)
	if err != nil {
		t.Errorf("Open with correct AAD should have succeeded: %v", err)
	}
}

// TestAEADWrongCounter tests that wrong counter is rejected
func TestAEADWrongCounter(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher, _ := NewAEADCipher(key, dirPrefix)

	plaintext := []byte("Secret message")
	aad := []byte("aad")

	// Encrypt with counter 1
	ciphertext, _ := cipher.Seal(1, aad, plaintext)

	// Try to decrypt with counter 2 (should fail)
	_, err := cipher.Open(2, aad, ciphertext)
	if err == nil {
		t.Error("Open with wrong counter should have failed")
	}
}

// TestAEADDifferentDirections tests that different direction prefixes produce different ciphertexts
func TestAEADDifferentDirections(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	c2s := [4]byte{0x01, 0x00, 0x00, 0x00}
	s2c := [4]byte{0x02, 0x00, 0x00, 0x00}

	cipher1, _ := NewAEADCipher(key, c2s)
	cipher2, _ := NewAEADCipher(key, s2c)

	plaintext := []byte("Same message")
	aad := []byte("same-aad")
	counter := uint64(1)

	ct1, _ := cipher1.Seal(counter, aad, plaintext)
	ct2, _ := cipher2.Seal(counter, aad, plaintext)

	// Different direction prefixes should produce different ciphertexts
	if bytes.Equal(ct1, ct2) {
		t.Error("Different direction prefixes should produce different ciphertexts")
	}

	// Each cipher should be able to decrypt its own ciphertext
	pt1, _ := cipher1.Open(counter, aad, ct1)
	pt2, _ := cipher2.Open(counter, aad, ct2)

	if !bytes.Equal(pt1, plaintext) || !bytes.Equal(pt2, plaintext) {
		t.Error("Failed to decrypt with correct direction cipher")
	}

	// Cross-decryption should fail
	if _, err := cipher1.Open(counter, aad, ct2); err == nil {
		t.Error("Cross-decryption should fail")
	}
	if _, err := cipher2.Open(counter, aad, ct1); err == nil {
		t.Error("Cross-decryption should fail")
	}
}

// TestAEADRekey tests rekeying functionality
func TestAEADRekey(t *testing.T) {
	var key1, key2 [32]byte
	if _, err := rand.Read(key1[:]); err != nil {
		t.Fatalf("Failed to generate key1: %v", err)
	}
	if _, err := rand.Read(key2[:]); err != nil {
		t.Fatalf("Failed to generate key2: %v", err)
	}

	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher1, _ := NewAEADCipher(key1, dirPrefix)

	// Rekey
	cipher2, err := cipher1.Rekey(key2)
	if err != nil {
		t.Fatalf("Rekey failed: %v", err)
	}

	// Direction prefix should be preserved
	if cipher2.directionPrefix != dirPrefix {
		t.Error("Direction prefix not preserved after rekey")
	}

	// Should detect when rekeying is needed
	if cipher1.ShouldRekey(1 << 30) {
		t.Error("ShouldRekey should return false below threshold")
	}
	if !cipher1.ShouldRekey(1 << 31) {
		t.Error("ShouldRekey should return true at threshold")
	}
}

// TestReplayFilter tests replay filter correctness
func TestReplayFilter(t *testing.T) {
	rf := NewReplayFilter()

	// Test 1: Accept first packet
	if !rf.Check(100) {
		t.Error("Should accept first packet")
	}

	// Test 2: Reject duplicate
	if rf.Check(100) {
		t.Error("Should reject duplicate packet")
	}

	// Test 3: Accept newer packet
	if !rf.Check(101) {
		t.Error("Should accept newer packet")
	}

	// Test 4: Accept slightly older packet within window
	if !rf.Check(99) {
		t.Error("Should accept packet within window")
	}

	// Test 5: Reject duplicate of older packet
	if rf.Check(99) {
		t.Error("Should reject duplicate of older packet")
	}

	// Test 6: Accept packet far in the future (slides window)
	if !rf.Check(1000) {
		t.Error("Should accept packet that slides window")
	}

	// Test 7: Reject packet too far in the past (beyond window)
	// Window is now at 1000, so anything <= 1000 - 2048 should be rejected
	if rf.Check(100) {
		t.Error("Should reject packet beyond window")
	}

	// Test 8: Accept packet within new window
	if !rf.Check(999) {
		t.Error("Should accept packet in new window")
	}
}

// TestReplayFilterEdgeCases tests edge cases
func TestReplayFilterEdgeCases(t *testing.T) {
	rf := NewReplayFilter()

	// Test starting from 0
	if !rf.Check(0) {
		t.Error("Should accept counter 0")
	}

	// Test sequential packets
	for i := uint64(1); i <= 100; i++ {
		if !rf.Check(i) {
			t.Errorf("Should accept sequential packet %d", i)
		}
	}

	// Test all duplicates should be rejected
	for i := uint64(0); i <= 100; i++ {
		if rf.Check(i) {
			t.Errorf("Should reject duplicate packet %d", i)
		}
	}

	// Test large gap (larger than window)
	if !rf.Check(3000) {
		t.Error("Should accept packet with large gap")
	}

	// Old packets should now be rejected
	if rf.Check(100) {
		t.Error("Should reject old packet after large gap")
	}

	// Packet within new window should work
	if !rf.Check(2999) {
		t.Error("Should accept packet in new window")
	}
}

// TestReplayFilterOutOfOrder tests out-of-order packet handling
func TestReplayFilterOutOfOrder(t *testing.T) {
	rf := NewReplayFilter()

	// Send packets out of order
	counters := []uint64{100, 105, 102, 104, 101, 103}
	for _, c := range counters {
		if !rf.Check(c) {
			t.Errorf("Should accept out-of-order packet %d", c)
		}
	}

	// All duplicates should be rejected
	for _, c := range counters {
		if rf.Check(c) {
			t.Errorf("Should reject duplicate packet %d", c)
		}
	}
}

// TestReplayFilterBoundary tests boundary conditions
func TestReplayFilterBoundary(t *testing.T) {
	rf := NewReplayFilter()

	// Start at a high counter
	start := uint64(1000000)
	if !rf.Check(start) {
		t.Error("Should accept initial high counter")
	}

	// Test exactly at window boundary
	boundary := start - ReplayWindowSize + 1
	if !rf.Check(boundary) {
		t.Error("Should accept packet at window boundary")
	}

	// Test just beyond window
	beyond := start - ReplayWindowSize
	if rf.Check(beyond) {
		t.Error("Should reject packet just beyond window")
	}
}

// Benchmarks

func BenchmarkDeriveKeys(b *testing.B) {
	var psk [32]byte
	salt := []byte("benchmark-salt")
	rand.Read(psk[:])

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = DeriveKeys(psk, salt)
	}
}

func BenchmarkAEADSeal(b *testing.B) {
	var key [32]byte
	rand.Read(key[:])
	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher, _ := NewAEADCipher(key, dirPrefix)

	plaintext := make([]byte, 1024)
	rand.Read(plaintext)
	aad := []byte("benchmark-aad")

	b.SetBytes(int64(len(plaintext)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = cipher.Seal(uint64(i), aad, plaintext)
	}
}

func BenchmarkAEADOpen(b *testing.B) {
	var key [32]byte
	rand.Read(key[:])
	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher, _ := NewAEADCipher(key, dirPrefix)

	plaintext := make([]byte, 1024)
	rand.Read(plaintext)
	aad := []byte("benchmark-aad")

	// Pre-encrypt
	ciphertext, _ := cipher.Seal(0, aad, plaintext)

	b.SetBytes(int64(len(plaintext)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = cipher.Open(0, aad, ciphertext)
	}
}

func BenchmarkAEADSealOpen(b *testing.B) {
	var key [32]byte
	rand.Read(key[:])
	dirPrefix := [4]byte{0x01, 0x02, 0x03, 0x04}
	cipher, _ := NewAEADCipher(key, dirPrefix)

	plaintext := make([]byte, 1024)
	rand.Read(plaintext)
	aad := []byte("benchmark-aad")

	b.SetBytes(int64(len(plaintext)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ciphertext, _ := cipher.Seal(uint64(i), aad, plaintext)
		_, _ = cipher.Open(uint64(i), aad, ciphertext)
	}
}

func BenchmarkReplayFilter(b *testing.B) {
	rf := NewReplayFilter()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rf.Check(uint64(i))
	}
}

func BenchmarkReplayFilterParallel(b *testing.B) {
	rf := NewReplayFilter()

	b.RunParallel(func(pb *testing.PB) {
		counter := uint64(0)
		for pb.Next() {
			counter++
			rf.Check(counter)
		}
	})
}
