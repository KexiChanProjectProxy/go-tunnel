package peer

import (
	"testing"
	"time"
)

func TestSessionExpiry(t *testing.T) {
	t.Run("creation with default timeout", func(t *testing.T) {
		se := NewSessionExpiry(0)

		if se == nil {
			t.Fatal("NewSessionExpiry returned nil")
		}

		if se.GetExpiryTimeout() != DefaultSessionExpiry {
			t.Errorf("default timeout mismatch: got %v, want %v",
				se.GetExpiryTimeout(), DefaultSessionExpiry)
		}

		if se.IsExpired() {
			t.Error("session should not be expired initially")
		}
	})

	t.Run("creation with custom timeout", func(t *testing.T) {
		timeout := 60 * time.Second
		se := NewSessionExpiry(timeout)

		if se.GetExpiryTimeout() != timeout {
			t.Errorf("timeout mismatch: got %v, want %v",
				se.GetExpiryTimeout(), timeout)
		}
	})

	t.Run("expiry after timeout", func(t *testing.T) {
		se := NewSessionExpiry(100 * time.Millisecond)

		if se.IsExpired() {
			t.Error("session should not be expired immediately")
		}

		time.Sleep(150 * time.Millisecond)

		if !se.IsExpired() {
			t.Error("session should be expired after timeout")
		}
	})

	t.Run("update activity prevents expiry", func(t *testing.T) {
		se := NewSessionExpiry(100 * time.Millisecond)

		time.Sleep(50 * time.Millisecond)
		se.UpdateActivity()

		time.Sleep(50 * time.Millisecond)

		if se.IsExpired() {
			t.Error("session should not expire after activity update")
		}

		time.Sleep(100 * time.Millisecond)

		if !se.IsExpired() {
			t.Error("session should expire after full timeout with no activity")
		}
	})

	t.Run("time since activity", func(t *testing.T) {
		se := NewSessionExpiry(5 * time.Second)

		time.Sleep(100 * time.Millisecond)

		timeSince := se.GetTimeSinceActivity()
		if timeSince < 100*time.Millisecond || timeSince > 150*time.Millisecond {
			t.Errorf("time since activity unexpected: %v", timeSince)
		}
	})

	t.Run("mark expired increments counter", func(t *testing.T) {
		se := NewSessionExpiry(5 * time.Second)

		if se.GetExpiredCount() != 0 {
			t.Error("initial expired count should be zero")
		}

		se.MarkExpired()
		if se.GetExpiredCount() != 1 {
			t.Errorf("expired count should be 1, got %d", se.GetExpiredCount())
		}

		se.MarkExpired()
		if se.GetExpiredCount() != 2 {
			t.Errorf("expired count should be 2, got %d", se.GetExpiredCount())
		}
	})

	t.Run("reset session", func(t *testing.T) {
		se := NewSessionExpiry(50 * time.Millisecond)

		time.Sleep(100 * time.Millisecond)

		if !se.IsExpired() {
			t.Error("session should be expired before reset")
		}

		se.Reset()

		if se.IsExpired() {
			t.Error("session should not be expired after reset")
		}

		timeSince := se.GetTimeSinceActivity()
		if timeSince > 10*time.Millisecond {
			t.Error("time since activity should be near zero after reset")
		}
	})

	t.Run("set expiry timeout", func(t *testing.T) {
		se := NewSessionExpiry(1 * time.Second)

		newTimeout := 5 * time.Second
		se.SetExpiryTimeout(newTimeout)

		if se.GetExpiryTimeout() != newTimeout {
			t.Errorf("timeout not updated: got %v, want %v",
				se.GetExpiryTimeout(), newTimeout)
		}
	})

	t.Run("concurrent access", func(t *testing.T) {
		se := NewSessionExpiry(1 * time.Second)

		done := make(chan bool)
		for i := 0; i < 10; i++ {
			go func() {
				for j := 0; j < 100; j++ {
					se.UpdateActivity()
					_ = se.IsExpired()
					_ = se.GetTimeSinceActivity()
					_ = se.GetExpiryTimeout()
					se.MarkExpired()
					se.Reset()
				}
				done <- true
			}()
		}

		for i := 0; i < 10; i++ {
			<-done
		}
	})
}

func TestPeerTimerExpiry(t *testing.T) {
	t.Run("expiry callback is called", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)

		// Use short expiry for testing
		pt := NewPeerTimer(peer, 1*time.Second, 100*time.Millisecond)

		// Set lastActivity to past time to trigger expiry
		pt.GetSessionExpiry().lastActivity = time.Now().Add(-200 * time.Millisecond)

		expiryCalled := make(chan bool, 1)
		onExpiry := func(p *Peer) {
			if p.ID != peer.ID {
				t.Errorf("wrong peer in callback: got %d, want %d", p.ID, peer.ID)
			}
			if p.GetState() != StateExpired {
				t.Errorf("peer state should be Expired, got %s", p.GetState())
			}
			select {
			case expiryCalled <- true:
			default:
			}
		}

		pt.Start(nil, onExpiry)
		defer pt.Stop()

		// Wait for expiry callback
		select {
		case <-expiryCalled:
			// Success
		case <-time.After(300 * time.Millisecond):
			t.Error("expiry callback not called within timeout")
		}

		if peer.GetState() != StateExpired {
			t.Errorf("peer state should be Expired, got %s", peer.GetState())
		}
	})

	t.Run("expiry prevented by activity updates", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)

		pt := NewPeerTimer(peer, 1*time.Second, 200*time.Millisecond)

		expiryCalled := false
		onExpiry := func(p *Peer) {
			expiryCalled = true
		}

		pt.Start(nil, onExpiry)
		defer pt.Stop()

		// Keep updating activity
		for i := 0; i < 5; i++ {
			time.Sleep(50 * time.Millisecond)
			pt.UpdateActivity()
		}

		if expiryCalled {
			t.Error("expiry should not be called when activity is updated")
		}

		if peer.GetState() != StateEstablished {
			t.Error("peer should still be established")
		}
	})

	t.Run("expiry only when established", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateNew)

		pt := NewPeerTimer(peer, 1*time.Second, 100*time.Millisecond)

		expiryCalled := false
		onExpiry := func(p *Peer) {
			expiryCalled = true
		}

		pt.Start(nil, onExpiry)
		defer pt.Stop()

		time.Sleep(200 * time.Millisecond)

		if expiryCalled {
			t.Error("expiry should not be called for non-established peer")
		}

		if peer.GetState() == StateExpired {
			t.Error("non-established peer should not transition to expired")
		}
	})

	t.Run("session recovery after expiry", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)

		pt := NewPeerTimer(peer, 1*time.Second, 100*time.Millisecond)

		expiryCalled := make(chan bool, 1)
		onExpiry := func(p *Peer) {
			select {
			case expiryCalled <- true:
			default:
			}
		}

		pt.Start(nil, onExpiry)
		defer pt.Stop()

		// Wait for expiry
		<-expiryCalled

		if peer.GetState() != StateExpired {
			t.Error("peer should be expired")
		}

		// Simulate re-handshake by resetting state
		peer.SetState(StateEstablished)
		pt.GetSessionExpiry().Reset()

		time.Sleep(50 * time.Millisecond)

		if peer.GetState() != StateEstablished {
			t.Error("peer should be re-established after reset")
		}
	})
}

func TestNATTraversalConfig(t *testing.T) {
	t.Run("default config", func(t *testing.T) {
		cfg := DefaultNATTraversalConfig()

		if cfg.KeepaliveInterval <= 0 {
			t.Error("default keepalive should be positive")
		}

		if cfg.SessionExpiry <= 0 {
			t.Error("default session expiry should be positive")
		}

		if cfg.RekeyInterval <= 0 {
			t.Error("default rekey interval should be positive")
		}

		if cfg.KeepaliveInterval >= cfg.SessionExpiry {
			t.Error("keepalive should be less than session expiry")
		}
	})

	t.Run("validate valid config", func(t *testing.T) {
		cfg := NATTraversalConfig{
			KeepaliveInterval: 25 * time.Second,
			SessionExpiry:     180 * time.Second,
			RekeyInterval:     2 * time.Hour,
			RekeyMaxMessages:  1000000,
			RekeyMaxBytes:     1 << 30,
			EnableRoamingLog:  true,
		}

		if err := ValidateNATTraversalConfig(cfg); err != nil {
			t.Errorf("valid config failed validation: %v", err)
		}
	})

	t.Run("validate negative keepalive", func(t *testing.T) {
		cfg := DefaultNATTraversalConfig()
		cfg.KeepaliveInterval = -1 * time.Second

		if err := ValidateNATTraversalConfig(cfg); err == nil {
			t.Error("should reject negative keepalive interval")
		}
	})

	t.Run("validate negative session expiry", func(t *testing.T) {
		cfg := DefaultNATTraversalConfig()
		cfg.SessionExpiry = -1 * time.Second

		if err := ValidateNATTraversalConfig(cfg); err == nil {
			t.Error("should reject negative session expiry")
		}
	})

	t.Run("validate keepalive >= expiry", func(t *testing.T) {
		cfg := DefaultNATTraversalConfig()
		cfg.KeepaliveInterval = 200 * time.Second
		cfg.SessionExpiry = 180 * time.Second

		if err := ValidateNATTraversalConfig(cfg); err == nil {
			t.Error("should reject keepalive >= session expiry")
		}
	})

	t.Run("validate negative rekey interval", func(t *testing.T) {
		cfg := DefaultNATTraversalConfig()
		cfg.RekeyInterval = -1 * time.Hour

		if err := ValidateNATTraversalConfig(cfg); err == nil {
			t.Error("should reject negative rekey interval")
		}
	})

	t.Run("validate zero intervals allowed", func(t *testing.T) {
		cfg := NATTraversalConfig{
			KeepaliveInterval: 0,
			SessionExpiry:     0,
			RekeyInterval:     0,
		}

		if err := ValidateNATTraversalConfig(cfg); err != nil {
			t.Errorf("zero intervals should be valid: %v", err)
		}
	})
}

func TestIntegrationTimerHandlers(t *testing.T) {
	t.Run("combined keepalive and expiry", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)
		peer.SetLastSend(time.Now().Add(-1 * time.Hour)) // Force keepalive

		pt := NewPeerTimer(peer, 50*time.Millisecond, 200*time.Millisecond)

		keepaliveCount := 0
		expiryCount := 0

		onKeepalive := func(p *Peer) {
			keepaliveCount++
			// Simulate sending keepalive
			p.SetLastSend(time.Now())
		}

		onExpiry := func(p *Peer) {
			expiryCount++
		}

		pt.Start(onKeepalive, onExpiry)
		defer pt.Stop()

		// Should send keepalives
		time.Sleep(150 * time.Millisecond)

		if keepaliveCount == 0 {
			t.Error("keepalive should have been called")
		}

		// Stop sending keepalives and wait for expiry
		onKeepalive = func(p *Peer) {
			// Don't update last send
		}

		time.Sleep(250 * time.Millisecond)

		if expiryCount == 0 {
			t.Error("expiry should have been called")
		}

		if peer.GetState() != StateExpired {
			t.Error("peer should be expired")
		}
	})

	t.Run("activity updates prevent expiry but allow keepalives", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)

		pt := NewPeerTimer(peer, 50*time.Millisecond, 200*time.Millisecond)

		keepaliveCount := 0
		expiryCount := 0

		onKeepalive := func(p *Peer) {
			keepaliveCount++
			p.SetLastSend(time.Now())
		}

		onExpiry := func(p *Peer) {
			expiryCount++
		}

		pt.Start(onKeepalive, onExpiry)
		defer pt.Stop()

		// Keep updating activity to prevent expiry
		done := make(chan bool)
		go func() {
			for i := 0; i < 5; i++ {
				time.Sleep(50 * time.Millisecond)
				pt.UpdateActivity()
			}
			done <- true
		}()

		<-done

		if keepaliveCount == 0 {
			t.Error("keepalives should still be sent")
		}

		if expiryCount > 0 {
			t.Error("expiry should not occur when activity is updated")
		}

		if peer.GetState() != StateEstablished {
			t.Error("peer should remain established")
		}
	})
}

func BenchmarkSessionExpiry(b *testing.B) {
	se := NewSessionExpiry(180 * time.Second)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		se.UpdateActivity()
		_ = se.IsExpired()
		_ = se.GetTimeSinceActivity()
	}
}

func BenchmarkPeerTimerActivity(b *testing.B) {
	peer := &Peer{
		ID:   1,
		Name: "test-peer",
	}
	pt := NewPeerTimer(peer, 25*time.Second, 180*time.Second)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pt.UpdateActivity()
	}
}
