package peer

import (
	"net/netip"
	"testing"
	"time"
)

func TestEndpointRoamingManager(t *testing.T) {
	t.Run("creation", func(t *testing.T) {
		er := NewEndpointRoaming(true)

		if er == nil {
			t.Fatal("NewEndpointRoaming returned nil")
		}

		endpoint := er.GetEndpoint()
		if endpoint.IsValid() {
			t.Error("initial endpoint should be invalid")
		}

		if er.GetRoamingCount() != 0 {
			t.Error("initial roaming count should be zero")
		}
	})

	t.Run("initial endpoint update", func(t *testing.T) {
		er := NewEndpointRoaming(false)

		addr := netip.MustParseAddrPort("192.168.1.100:51820")
		roamed := er.UpdateEndpoint(addr, "test-peer")

		if !roamed {
			t.Error("initial update should return roamed=true")
		}

		if er.GetEndpoint() != addr {
			t.Errorf("endpoint mismatch: got %v, want %v", er.GetEndpoint(), addr)
		}

		if er.GetRoamingCount() != 1 {
			t.Errorf("roaming count should be 1, got %d", er.GetRoamingCount())
		}
	})

	t.Run("endpoint roaming detection", func(t *testing.T) {
		er := NewEndpointRoaming(false)

		addr1 := netip.MustParseAddrPort("192.168.1.100:51820")
		addr2 := netip.MustParseAddrPort("192.168.1.101:51821")

		er.UpdateEndpoint(addr1, "test-peer")

		roamed := er.UpdateEndpoint(addr2, "test-peer")
		if !roamed {
			t.Error("endpoint change should return roamed=true")
		}

		if er.GetEndpoint() != addr2 {
			t.Errorf("endpoint not updated: got %v, want %v", er.GetEndpoint(), addr2)
		}

		if er.GetRoamingCount() != 2 {
			t.Errorf("roaming count should be 2, got %d", er.GetRoamingCount())
		}
	})

	t.Run("no roaming when endpoint unchanged", func(t *testing.T) {
		er := NewEndpointRoaming(false)

		addr := netip.MustParseAddrPort("192.168.1.100:51820")

		er.UpdateEndpoint(addr, "test-peer")
		count1 := er.GetRoamingCount()

		roamed := er.UpdateEndpoint(addr, "test-peer")
		if roamed {
			t.Error("should not detect roaming when endpoint unchanged")
		}

		count2 := er.GetRoamingCount()
		if count2 != count1 {
			t.Error("roaming count should not increase when endpoint unchanged")
		}
	})

	t.Run("multiple roaming events", func(t *testing.T) {
		er := NewEndpointRoaming(false)

		endpoints := []netip.AddrPort{
			netip.MustParseAddrPort("192.168.1.100:51820"),
			netip.MustParseAddrPort("10.0.0.1:12345"),
			netip.MustParseAddrPort("172.16.0.5:9999"),
			netip.MustParseAddrPort("192.168.1.100:51820"), // Back to first
		}

		for i, addr := range endpoints {
			roamed := er.UpdateEndpoint(addr, "test-peer")
			if !roamed {
				t.Errorf("update %d should detect roaming", i)
			}
		}

		if er.GetRoamingCount() != uint64(len(endpoints)) {
			t.Errorf("roaming count mismatch: got %d, want %d",
				er.GetRoamingCount(), len(endpoints))
		}
	})

	t.Run("last update timestamp", func(t *testing.T) {
		er := NewEndpointRoaming(false)

		before := time.Now()
		addr := netip.MustParseAddrPort("192.168.1.100:51820")
		er.UpdateEndpoint(addr, "test-peer")
		after := time.Now()

		lastUpdate := er.GetLastUpdate()
		if lastUpdate.Before(before) || lastUpdate.After(after) {
			t.Error("last update timestamp out of expected range")
		}
	})

	t.Run("logging throttle", func(t *testing.T) {
		er := NewEndpointRoaming(true)
		er.logThrottle = 50 * time.Millisecond

		// First update should log
		addr1 := netip.MustParseAddrPort("192.168.1.100:51820")
		er.UpdateEndpoint(addr1, "test-peer")

		// Immediate update should be throttled
		addr2 := netip.MustParseAddrPort("192.168.1.101:51821")
		er.UpdateEndpoint(addr2, "test-peer")

		// Wait for throttle to expire
		time.Sleep(er.logThrottle + 10*time.Millisecond)

		// This should log again
		addr3 := netip.MustParseAddrPort("192.168.1.102:51822")
		er.UpdateEndpoint(addr3, "test-peer")
	})

	t.Run("enable/disable logging", func(t *testing.T) {
		er := NewEndpointRoaming(true)

		er.SetLoggingEnabled(false)
		// Should not log even if endpoint changes
		addr := netip.MustParseAddrPort("192.168.1.100:51820")
		er.UpdateEndpoint(addr, "test-peer")

		er.SetLoggingEnabled(true)
		// Should log now
		addr2 := netip.MustParseAddrPort("192.168.1.101:51821")
		er.UpdateEndpoint(addr2, "test-peer")
	})

	t.Run("concurrent updates", func(t *testing.T) {
		er := NewEndpointRoaming(false)

		done := make(chan bool)
		for i := 0; i < 10; i++ {
			go func(id int) {
				for j := 0; j < 100; j++ {
					addr := netip.MustParseAddrPort("192.168.1.1:51820")
					er.UpdateEndpoint(addr, "test-peer")
					_ = er.GetEndpoint()
					_ = er.GetRoamingCount()
					_ = er.GetLastUpdate()
				}
				done <- true
			}(i)
		}

		for i := 0; i < 10; i++ {
			<-done
		}

		// Should have updated at least once
		if !er.GetEndpoint().IsValid() {
			t.Error("endpoint should be valid after concurrent updates")
		}
	})
}

func TestPeerTimerRoaming(t *testing.T) {
	t.Run("update endpoint through timer", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}

		pt := NewPeerTimer(peer, 1*time.Second, 5*time.Second)

		addr1 := netip.MustParseAddrPort("192.168.1.100:51820")
		roamed := pt.UpdateEndpoint(addr1)

		if !roamed {
			t.Error("initial endpoint should trigger roaming detection")
		}

		if peer.GetEndpoint() != addr1 {
			t.Errorf("peer endpoint not updated: got %v, want %v",
				peer.GetEndpoint(), addr1)
		}
	})

	t.Run("roaming count tracking", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}

		pt := NewPeerTimer(peer, 1*time.Second, 5*time.Second)

		addresses := []netip.AddrPort{
			netip.MustParseAddrPort("192.168.1.100:51820"),
			netip.MustParseAddrPort("192.168.1.101:51821"),
			netip.MustParseAddrPort("192.168.1.102:51822"),
		}

		for _, addr := range addresses {
			pt.UpdateEndpoint(addr)
		}

		count := pt.GetEndpointRoaming().GetRoamingCount()
		if count != uint64(len(addresses)) {
			t.Errorf("roaming count mismatch: got %d, want %d", count, len(addresses))
		}
	})
}

func TestIntegrationProcessInboundRoaming(t *testing.T) {
	t.Run("atomic endpoint update on packet receive", func(t *testing.T) {
		peer := &Peer{
			ID:   1,
			Name: "test-peer",
		}
		peer.SetState(StateEstablished)

		pt := NewPeerTimer(peer, 25*time.Second, 180*time.Second)

		// Simulate receiving packets from different source addresses
		sources := []netip.AddrPort{
			netip.MustParseAddrPort("203.0.113.10:51820"),
			netip.MustParseAddrPort("198.51.100.20:41234"),
			netip.MustParseAddrPort("192.0.2.30:33456"),
		}

		for i, src := range sources {
			roamed := pt.UpdateEndpoint(src)

			if !roamed {
				t.Errorf("update %d should detect roaming", i)
			}

			if peer.GetEndpoint() != src {
				t.Errorf("peer endpoint not updated to %v", src)
			}

			// Update activity to simulate packet processing
			pt.UpdateActivity()
		}

		// Verify roaming count
		count := pt.GetEndpointRoaming().GetRoamingCount()
		if count != uint64(len(sources)) {
			t.Errorf("roaming count mismatch: got %d, want %d", count, len(sources))
		}
	})
}

func BenchmarkEndpointUpdate(b *testing.B) {
	er := NewEndpointRoaming(false)
	addr := netip.MustParseAddrPort("192.168.1.100:51820")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		er.UpdateEndpoint(addr, "test-peer")
	}
}

func BenchmarkEndpointRoaming(b *testing.B) {
	er := NewEndpointRoaming(false)
	addr1 := netip.MustParseAddrPort("192.168.1.100:51820")
	addr2 := netip.MustParseAddrPort("192.168.1.101:51821")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%2 == 0 {
			er.UpdateEndpoint(addr1, "test-peer")
		} else {
			er.UpdateEndpoint(addr2, "test-peer")
		}
	}
}
