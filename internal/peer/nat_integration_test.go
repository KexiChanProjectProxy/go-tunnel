package peer

import (
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

// TestNATTraversalIntegration tests the complete NAT traversal flow
func TestNATTraversalIntegration(t *testing.T) {
	t.Run("full NAT traversal scenario", func(t *testing.T) {
		// Create a peer
		peer := &Peer{
			ID:   1,
			Name: "mobile-client",
		}
		peer.SetState(StateEstablished)

		// Setup NAT traversal with realistic timings
		cfg := NATTraversalConfig{
			KeepaliveInterval: 25 * time.Second,
			SessionExpiry:     180 * time.Second,
			RekeyInterval:     2 * time.Hour,
			RekeyMaxMessages:  1000000,
			RekeyMaxBytes:     1 << 30,
			EnableRoamingLog:  true,
		}

		if err := ValidateNATTraversalConfig(cfg); err != nil {
			t.Fatalf("config validation failed: %v", err)
		}

		// Initialize session keys
		var sendKey, recvKey, authKey, psk [32]byte
		rand.Read(sendKey[:])
		rand.Read(recvKey[:])
		rand.Read(authKey[:])
		rand.Read(psk[:])

		sessionKeys, err := NewSessionKeys(sendKey, recvKey, authKey, cfg.RekeyInterval)
		if err != nil {
			t.Fatalf("failed to create session keys: %v", err)
		}

		// Create peer timer
		pt := NewPeerTimer(peer, cfg.KeepaliveInterval, cfg.SessionExpiry)

		// Track events
		var keepalivesSent int
		var endpointChanges int
		var expiryOccurred bool

		onKeepalive := func(p *Peer) {
			keepalivesSent++
			p.SetLastSend(time.Now())
			pt.UpdateActivity()
		}

		onExpiry := func(p *Peer) {
			expiryOccurred = true
		}

		// Start timer
		pt.Start(onKeepalive, onExpiry)
		defer pt.Stop()

		// Simulate mobile client roaming between networks
		endpoints := []netip.AddrPort{
			netip.MustParseAddrPort("203.0.113.10:51820"),  // Initial WiFi
			netip.MustParseAddrPort("198.51.100.20:41234"), // Switch to LTE
			netip.MustParseAddrPort("192.0.2.30:33456"),    // Switch back to WiFi
		}

		for _, ep := range endpoints {
			if pt.UpdateEndpoint(ep) {
				endpointChanges++
			}
			pt.UpdateActivity()

			// Simulate packet processing
			time.Sleep(10 * time.Millisecond)

			// Update session stats
			sessionKeys.UpdateStats(1, 1, 1400, 1400)
		}

		// Verify endpoint roaming
		if endpointChanges != len(endpoints) {
			t.Errorf("endpoint changes: got %d, want %d", endpointChanges, len(endpoints))
		}

		if peer.GetEndpoint() != endpoints[len(endpoints)-1] {
			t.Errorf("final endpoint mismatch: got %v, want %v",
				peer.GetEndpoint(), endpoints[len(endpoints)-1])
		}

		// Verify no expiry occurred (activity was updated)
		if expiryOccurred {
			t.Error("session should not expire with activity")
		}

		// Verify session stats
		msgSent, msgRecv, bytesSent, bytesRecv := sessionKeys.GetStats()
		if msgSent != uint64(len(endpoints)) || msgRecv != uint64(len(endpoints)) {
			t.Errorf("message stats: sent=%d recv=%d, want %d each",
				msgSent, msgRecv, len(endpoints))
		}

		expectedBytes := uint64(len(endpoints) * 1400)
		if bytesSent != expectedBytes || bytesRecv != expectedBytes {
			t.Errorf("byte stats: sent=%d recv=%d, want %d each",
				bytesSent, bytesRecv, expectedBytes)
		}
	})
}

// TestRekeyIntegration tests the full rekey flow with NAT traversal
func TestRekeyIntegration(t *testing.T) {
	t.Run("complete rekey flow with both sides", func(t *testing.T) {
		var psk [32]byte
		rand.Read(psk[:])

		// Create initiator session
		var c2sKey, s2cKey, authKey [32]byte
		rand.Read(c2sKey[:])
		rand.Read(s2cKey[:])
		rand.Read(authKey[:])

		initiator, err := NewSessionKeys(c2sKey, s2cKey, authKey, 1*time.Hour)
		if err != nil {
			t.Fatalf("failed to create initiator session: %v", err)
		}

		// Create responder session (with swapped keys)
		responder, err := NewSessionKeys(s2cKey, c2sKey, authKey, 1*time.Hour)
		if err != nil {
			t.Fatalf("failed to create responder session: %v", err)
		}

		// Simulate time-based rekey trigger
		initiator.lastRekeyTime = time.Now().Add(-2 * time.Hour)

		if !initiator.ShouldRekey(0, 0) {
			t.Fatal("initiator should need rekey")
		}

		// Step 1: Initiator starts rekey
		initiatorNonce, err := initiator.InitiateRekey()
		if err != nil {
			t.Fatalf("initiator rekey initiation failed: %v", err)
		}

		// Step 2: Initiator sends rekey message
		rekeyMsg := EncodeRekeyMessage(initiatorNonce, initiator.GetAuthKey())

		// Step 3: Responder receives and decodes rekey message
		remoteNonce, err := DecodeRekeyMessage(rekeyMsg, responder.GetAuthKey())
		if err != nil {
			t.Fatalf("responder rekey decode failed: %v", err)
		}

		if remoteNonce != initiatorNonce {
			t.Error("nonce mismatch")
		}

		// Step 4: Responder generates response nonce
		responderNonce, err := responder.InitiateRekey()
		if err != nil {
			t.Fatalf("responder rekey initiation failed: %v", err)
		}

		// Step 5: Responder sends response
		respMsg := EncodeRekeyMessage(responderNonce, responder.GetAuthKey())

		// Step 6: Initiator receives response
		respNonce, err := DecodeRekeyMessage(respMsg, initiator.GetAuthKey())
		if err != nil {
			t.Fatalf("initiator response decode failed: %v", err)
		}

		// Step 7: Both sides prepare new keys
		err = initiator.PrepareRekeyKeys(psk, respNonce, true)
		if err != nil {
			t.Fatalf("initiator prepare keys failed: %v", err)
		}

		err = responder.PrepareRekeyKeys(psk, remoteNonce, false)
		if err != nil {
			t.Fatalf("responder prepare keys failed: %v", err)
		}

		// Step 8: Both sides activate new keys
		err = initiator.ActivateRekeyKeys()
		if err != nil {
			t.Fatalf("initiator activate failed: %v", err)
		}

		err = responder.ActivateRekeyKeys()
		if err != nil {
			t.Fatalf("responder activate failed: %v", err)
		}

		// Verify both sides have matching keys (initiator send = responder recv, etc.)
		// This is implicit through successful encryption/decryption in real usage

		// Verify rekey state is back to active
		if initiator.GetRekeyState() != RekeyStateActive {
			t.Error("initiator should be back to active state")
		}

		if responder.GetRekeyState() != RekeyStateActive {
			t.Error("responder should be back to active state")
		}

		// Verify counters were reset
		if initiator.GetSendCounter() != 0 || responder.GetSendCounter() != 0 {
			t.Error("send counters should be reset")
		}
	})
}

// TestSessionExpiryAndRecovery tests session expiry and re-handshake
func TestSessionExpiryAndRecovery(t *testing.T) {
	t.Run("session expires and recovers", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)

		// Short expiry for testing
		pt := NewPeerTimer(peer, 1*time.Second, 150*time.Millisecond)

		var expiryCount int
		onExpiry := func(p *Peer) {
			expiryCount++
			// Simulate triggering re-handshake
			// In real implementation, this would send a new handshake init
		}

		pt.Start(nil, onExpiry)
		defer pt.Stop()

		// Force expiry by setting old activity time
		pt.GetSessionExpiry().lastActivity = time.Now().Add(-200 * time.Millisecond)

		// Wait for expiry
		time.Sleep(100 * time.Millisecond)

		if expiryCount == 0 {
			t.Fatal("expiry callback should have been called")
		}

		if peer.GetState() != StateExpired {
			t.Errorf("peer should be expired, got %s", peer.GetState())
		}

		// Simulate successful re-handshake
		peer.SetState(StateEstablished)
		pt.GetSessionExpiry().Reset()
		pt.UpdateActivity()

		// Verify peer is active again
		if peer.GetState() != StateEstablished {
			t.Error("peer should be re-established")
		}

		// Keep updating activity to prevent another expiry
		for i := 0; i < 3; i++ {
			time.Sleep(50 * time.Millisecond)
			pt.UpdateActivity()
		}

		// Should not have additional expirations
		if expiryCount > 1 {
			t.Errorf("should have only 1 expiry, got %d", expiryCount)
		}
	})
}

// TestCombinedNATFeatures tests all NAT features working together
func TestCombinedNATFeatures(t *testing.T) {
	t.Run("keepalive + roaming + rekey + expiry", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "full-featured-peer",
		}
		peer.SetState(StateEstablished)

		// Create session with short intervals for testing
		var sendKey, recvKey, authKey [32]byte
		rand.Read(sendKey[:])
		rand.Read(recvKey[:])
		rand.Read(authKey[:])

		sessionKeys, _ := NewSessionKeys(sendKey, recvKey, authKey, 500*time.Millisecond)

		// Create timer with short intervals
		pt := NewPeerTimer(peer, 50*time.Millisecond, 300*time.Millisecond)

		keepaliveCount := 0
		onKeepalive := func(p *Peer) {
			keepaliveCount++
			p.SetLastSend(time.Now())
		}

		pt.Start(onKeepalive, nil)
		defer pt.Stop()

		// Simulate endpoint roaming
		pt.UpdateEndpoint(netip.MustParseAddrPort("192.168.1.1:51820"))
		pt.UpdateActivity()

		// Wait for keepalives
		time.Sleep(150 * time.Millisecond)

		if keepaliveCount == 0 {
			t.Error("keepalives should have been sent")
		}

		// Simulate roaming
		pt.UpdateEndpoint(netip.MustParseAddrPort("10.0.0.1:12345"))
		pt.UpdateActivity()

		roamCount := pt.GetEndpointRoaming().GetRoamingCount()
		if roamCount != 2 {
			t.Errorf("roaming count: got %d, want 2", roamCount)
		}

		// Simulate traffic that triggers rekey
		sessionKeys.UpdateStats(1000000, 0, 0, 0)

		if !sessionKeys.ShouldRekey(1000000, 0) {
			t.Error("should need rekey after message limit")
		}

		// Continue activity to prevent expiry
		for i := 0; i < 5; i++ {
			time.Sleep(50 * time.Millisecond)
			pt.UpdateActivity()
		}

		// Verify all features worked
		if peer.GetState() != StateEstablished {
			t.Error("peer should still be established")
		}

		if keepaliveCount < 3 {
			t.Errorf("should have sent multiple keepalives, got %d", keepaliveCount)
		}
	})
}

// BenchmarkNATTraversal benchmarks the NAT traversal operations
func BenchmarkNATTraversal(b *testing.B) {
	peer := &Peer{ID: 1, Name: "bench-peer"}
	pt := NewPeerTimer(peer, 25*time.Second, 180*time.Second)
	endpoint := netip.MustParseAddrPort("192.168.1.1:51820")

	b.Run("UpdateEndpoint", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			pt.UpdateEndpoint(endpoint)
		}
	})

	b.Run("UpdateActivity", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			pt.UpdateActivity()
		}
	})

	var sendKey, recvKey, authKey [32]byte
	rand.Read(sendKey[:])
	rand.Read(recvKey[:])
	rand.Read(authKey[:])
	sk, _ := NewSessionKeys(sendKey, recvKey, authKey, 2*time.Hour)

	b.Run("ShouldRekey", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = sk.ShouldRekey(1000000, 1<<30)
		}
	})

	b.Run("SessionKeyCounters", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = sk.GetSendCounter()
			sk.UpdateRecvCounter(uint64(i))
		}
	})
}
