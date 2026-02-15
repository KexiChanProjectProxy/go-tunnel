package peer

import (
	"testing"
	"time"
)

func TestKeepaliveManager(t *testing.T) {
	t.Run("creation with valid interval", func(t *testing.T) {
		interval := 25 * time.Second
		km := NewKeepaliveManager(interval)

		if km == nil {
			t.Fatal("NewKeepaliveManager returned nil")
		}

		if km.GetInterval() != interval {
			t.Errorf("interval mismatch: got %v, want %v", km.GetInterval(), interval)
		}

		if !km.IsEnabled() {
			t.Error("keepalive should be enabled with positive interval")
		}
	})

	t.Run("disabled when interval is zero", func(t *testing.T) {
		km := NewKeepaliveManager(0)

		if km.IsEnabled() {
			t.Error("keepalive should be disabled with zero interval")
		}
	})

	t.Run("should send keepalive after interval", func(t *testing.T) {
		interval := 100 * time.Millisecond
		km := NewKeepaliveManager(interval)

		// Initially should not need to send
		lastSend := time.Now()
		if km.ShouldSendKeepalive(lastSend) {
			t.Error("should not send keepalive immediately")
		}

		// After interval, should send
		time.Sleep(interval + 10*time.Millisecond)
		if !km.ShouldSendKeepalive(lastSend) {
			t.Error("should send keepalive after interval")
		}
	})

	t.Run("mark keepalive sent", func(t *testing.T) {
		interval := 50 * time.Millisecond
		km := NewKeepaliveManager(interval)

		km.MarkKeepaliveSent()
		lastSend := time.Now()

		time.Sleep(interval + 10*time.Millisecond)

		// Should send based on lastSend time, not internal timestamp
		if !km.ShouldSendKeepalive(lastSend.Add(-interval)) {
			t.Error("should send keepalive based on lastSend parameter")
		}
	})

	t.Run("set interval", func(t *testing.T) {
		km := NewKeepaliveManager(10 * time.Second)

		newInterval := 30 * time.Second
		km.SetInterval(newInterval)

		if km.GetInterval() != newInterval {
			t.Errorf("interval not updated: got %v, want %v", km.GetInterval(), newInterval)
		}
	})

	t.Run("disable by setting zero interval", func(t *testing.T) {
		km := NewKeepaliveManager(10 * time.Second)

		if !km.IsEnabled() {
			t.Error("should be enabled initially")
		}

		km.SetInterval(0)

		if km.IsEnabled() {
			t.Error("should be disabled after setting zero interval")
		}

		if km.ShouldSendKeepalive(time.Now().Add(-1 * time.Hour)) {
			t.Error("should not send keepalive when disabled")
		}
	})

	t.Run("concurrent access", func(t *testing.T) {
		km := NewKeepaliveManager(10 * time.Second)

		done := make(chan bool)
		for i := 0; i < 10; i++ {
			go func() {
				for j := 0; j < 100; j++ {
					km.SetInterval(time.Duration(j) * time.Millisecond)
					_ = km.GetInterval()
					_ = km.IsEnabled()
					km.ShouldSendKeepalive(time.Now())
					km.MarkKeepaliveSent()
				}
				done <- true
			}()
		}

		for i := 0; i < 10; i++ {
			<-done
		}
	})
}

func TestKeepalivePacketEncoding(t *testing.T) {
	t.Run("encode and decode", func(t *testing.T) {
		packet := EncodeKeepalivePacket()

		if len(packet) != 8 {
			t.Errorf("packet length mismatch: got %d, want 8", len(packet))
		}

		timestamp, err := DecodeKeepalivePacket(packet)
		if err != nil {
			t.Fatalf("failed to decode keepalive packet: %v", err)
		}

		// Timestamp should be very recent
		diff := time.Since(timestamp)
		if diff < 0 || diff > time.Second {
			t.Errorf("timestamp too far from now: %v", diff)
		}
	})

	t.Run("decode short packet", func(t *testing.T) {
		shortPacket := []byte{1, 2, 3}

		_, err := DecodeKeepalivePacket(shortPacket)
		if err == nil {
			t.Error("expected error for short packet")
		}
	})

	t.Run("round-trip preserves timestamp", func(t *testing.T) {
		before := time.Now()
		packet := EncodeKeepalivePacket()
		time.Sleep(10 * time.Millisecond)
		timestamp, err := DecodeKeepalivePacket(packet)

		if err != nil {
			t.Fatalf("decode failed: %v", err)
		}

		// Timestamp should be between before and now
		if timestamp.Before(before) {
			t.Error("timestamp is before encoding time")
		}

		if timestamp.After(time.Now()) {
			t.Error("timestamp is in the future")
		}
	})
}

func TestPeerTimerKeepalive(t *testing.T) {
	t.Run("keepalive callback is called", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetLastSend(time.Now().Add(-1 * time.Hour)) // Force keepalive

		pt := NewPeerTimer(peer, 50*time.Millisecond, 5*time.Second)

		keepaliveCalled := make(chan bool, 1)
		onKeepalive := func(p *Peer) {
			if p.ID != peer.ID {
				t.Errorf("wrong peer in callback: got %d, want %d", p.ID, peer.ID)
			}
			select {
			case keepaliveCalled <- true:
			default:
			}
		}

		pt.Start(onKeepalive, nil)
		defer pt.Stop()

		// Wait for keepalive callback
		select {
		case <-keepaliveCalled:
			// Success
		case <-time.After(200 * time.Millisecond):
			t.Error("keepalive callback not called within timeout")
		}
	})

	t.Run("keepalive not called when disabled", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}

		// Disable keepalive by setting zero interval
		pt := NewPeerTimer(peer, 0, 5*time.Second)

		keepaliveCalled := false
		onKeepalive := func(p *Peer) {
			keepaliveCalled = true
		}

		pt.Start(onKeepalive, nil)
		defer pt.Stop()

		time.Sleep(100 * time.Millisecond)

		if keepaliveCalled {
			t.Error("keepalive callback should not be called when disabled")
		}
	})
}

func BenchmarkKeepaliveEncoding(b *testing.B) {
	for i := 0; i < b.N; i++ {
		packet := EncodeKeepalivePacket()
		_, _ = DecodeKeepalivePacket(packet)
	}
}

func BenchmarkKeepaliveShouldSend(b *testing.B) {
	km := NewKeepaliveManager(25 * time.Second)
	lastSend := time.Now()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = km.ShouldSendKeepalive(lastSend)
	}
}
