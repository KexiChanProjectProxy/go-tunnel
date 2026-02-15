package peer

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestPeerStateString tests the string representation of PeerState
func TestPeerStateString(t *testing.T) {
	tests := []struct {
		state PeerState
		want  string
	}{
		{StateNew, "New"},
		{StateHandshake, "Handshake"},
		{StateEstablished, "Established"},
		{StateExpired, "Expired"},
		{PeerState(999), "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := tt.state.String()
			if got != tt.want {
				t.Errorf("PeerState.String() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPeerStateTransitions tests peer state lifecycle transitions
func TestPeerStateTransitions(t *testing.T) {
	peer := &Peer{
		ID:   1,
		Name: "test-peer",
	}

	// Initial state should be zero value (StateNew)
	if got := peer.GetState(); got != StateNew {
		t.Errorf("initial state = %v, want %v", got, StateNew)
	}

	// Transition through states
	transitions := []PeerState{
		StateHandshake,
		StateEstablished,
		StateExpired,
		StateNew, // Can go back to new for re-handshake
	}

	for _, state := range transitions {
		peer.SetState(state)
		if got := peer.GetState(); got != state {
			t.Errorf("after SetState(%v), GetState() = %v", state, got)
		}
	}
}

// TestPeerEndpointManagement tests endpoint get/set operations
func TestPeerEndpointManagement(t *testing.T) {
	peer := &Peer{ID: 1, Name: "test"}

	// Initial endpoint should be invalid
	if got := peer.GetEndpoint(); got.IsValid() {
		t.Errorf("initial endpoint should be invalid, got %v", got)
	}

	// Set and verify endpoint
	addr := netip.MustParseAddrPort("192.168.1.100:51820")
	peer.SetEndpoint(addr)

	if got := peer.GetEndpoint(); got != addr {
		t.Errorf("GetEndpoint() = %v, want %v", got, addr)
	}

	// Update endpoint
	newAddr := netip.MustParseAddrPort("10.0.0.50:12345")
	peer.SetEndpoint(newAddr)

	if got := peer.GetEndpoint(); got != newAddr {
		t.Errorf("GetEndpoint() = %v, want %v", got, newAddr)
	}
}

// TestPeerTimestamps tests last send/recv timestamp management
func TestPeerTimestamps(t *testing.T) {
	peer := &Peer{ID: 1, Name: "test"}

	// Initial timestamps should be zero
	if !peer.GetLastRecv().IsZero() {
		t.Error("initial LastRecv should be zero")
	}
	if !peer.GetLastSend().IsZero() {
		t.Error("initial LastSend should be zero")
	}

	// Set timestamps
	now := time.Now()
	peer.SetLastRecv(now)
	peer.SetLastSend(now)

	if got := peer.GetLastRecv(); !got.Equal(now) {
		t.Errorf("GetLastRecv() = %v, want %v", got, now)
	}
	if got := peer.GetLastSend(); !got.Equal(now) {
		t.Errorf("GetLastSend() = %v, want %v", got, now)
	}

	// Test UpdateActivity
	time.Sleep(10 * time.Millisecond)
	peer.UpdateActivity()

	if peer.GetLastRecv().Before(now) || peer.GetLastRecv().Equal(now) {
		t.Error("UpdateActivity should update LastRecv to a later time")
	}
	if peer.GetLastSend().Before(now) || peer.GetLastSend().Equal(now) {
		t.Error("UpdateActivity should update LastSend to a later time")
	}
}

// TestPeerKeepalive tests keepalive interval management
func TestPeerKeepalive(t *testing.T) {
	peer := &Peer{ID: 1, Name: "test"}

	// Initial keepalive should be zero
	if got := peer.GetKeepalive(); got != 0 {
		t.Errorf("initial keepalive = %v, want 0", got)
	}

	// Set keepalive
	interval := 25 * time.Second
	peer.SetKeepalive(interval)

	if got := peer.GetKeepalive(); got != interval {
		t.Errorf("GetKeepalive() = %v, want %v", got, interval)
	}
}

// TestPeerIsAllowedIP tests the AllowedIPs membership check
func TestPeerIsAllowedIP(t *testing.T) {
	peer := &Peer{
		ID:   1,
		Name: "test",
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
			netip.MustParsePrefix("192.168.1.0/24"),
			netip.MustParsePrefix("fd00::/64"),
		},
	}

	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"exact /32 match", "10.0.0.2", true},
		{"subnet match start", "192.168.1.1", true},
		{"subnet match middle", "192.168.1.128", true},
		{"subnet match end", "192.168.1.254", true},
		{"no match - different subnet", "192.168.2.1", false},
		{"no match - outside range", "10.0.0.3", false},
		{"ipv6 match", "fd00::1", true},
		{"ipv6 no match", "fe80::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tt.ip)
			got := peer.IsAllowedIP(ip)
			if got != tt.want {
				t.Errorf("IsAllowedIP(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

// TestPeerTableAddPeer tests adding peers to the table
func TestPeerTableAddPeer(t *testing.T) {
	table := NewPeerTable()

	peer1 := &Peer{
		ID:       1,
		Name:     "peer1",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	peer2 := &Peer{
		ID:       2,
		Name:     "peer2",
		TunnelIP: netip.MustParseAddr("10.0.0.3"),
	}

	// Add first peer
	if err := table.AddPeer(peer1); err != nil {
		t.Fatalf("AddPeer(peer1) failed: %v", err)
	}

	// Add second peer
	if err := table.AddPeer(peer2); err != nil {
		t.Fatalf("AddPeer(peer2) failed: %v", err)
	}

	// Try to add duplicate ID
	duplicatePeer := &Peer{
		ID:       1,
		Name:     "duplicate",
		TunnelIP: netip.MustParseAddr("10.0.0.4"),
	}
	if err := table.AddPeer(duplicatePeer); err == nil {
		t.Error("AddPeer with duplicate ID should fail")
	}

	// Verify count
	if got := table.Count(); got != 2 {
		t.Errorf("Count() = %d, want 2", got)
	}
}

// TestPeerTableAddPeerNil tests error handling for nil peer
func TestPeerTableAddPeerNil(t *testing.T) {
	table := NewPeerTable()

	if err := table.AddPeer(nil); err == nil {
		t.Error("AddPeer(nil) should return error")
	}
}

// TestPeerTableLookupByID tests peer lookup by ID
func TestPeerTableLookupByID(t *testing.T) {
	table := NewPeerTable()

	peer := &Peer{
		ID:       42,
		Name:     "test-peer",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	if err := table.AddPeer(peer); err != nil {
		t.Fatalf("AddPeer failed: %v", err)
	}

	// Lookup existing peer
	found := table.LookupByID(42)
	if found != peer {
		t.Errorf("LookupByID(42) = %v, want %v", found, peer)
	}

	// Lookup non-existent peer
	notFound := table.LookupByID(999)
	if notFound != nil {
		t.Errorf("LookupByID(999) = %v, want nil", notFound)
	}
}

// TestPeerTableLookupByAddr tests peer lookup by endpoint address
func TestPeerTableLookupByAddr(t *testing.T) {
	table := NewPeerTable()

	peer := &Peer{
		ID:       1,
		Name:     "test",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	if err := table.AddPeer(peer); err != nil {
		t.Fatalf("AddPeer failed: %v", err)
	}

	addr := netip.MustParseAddrPort("192.168.1.100:51820")

	// Initially, no address mapping exists
	if found := table.LookupByAddr(addr); found != nil {
		t.Errorf("LookupByAddr before UpdateEndpoint should return nil, got %v", found)
	}

	// Update endpoint
	table.UpdateEndpoint(peer, addr)

	// Now lookup should work
	found := table.LookupByAddr(addr)
	if found != peer {
		t.Errorf("LookupByAddr(%v) = %v, want %v", addr, found, peer)
	}

	// Lookup with invalid address
	if found := table.LookupByAddr(netip.AddrPort{}); found != nil {
		t.Errorf("LookupByAddr(invalid) should return nil, got %v", found)
	}
}

// TestPeerTableLookupByDstIP tests peer lookup by tunnel IP
func TestPeerTableLookupByDstIP(t *testing.T) {
	table := NewPeerTable()

	peer := &Peer{
		ID:       1,
		Name:     "test",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	if err := table.AddPeer(peer); err != nil {
		t.Fatalf("AddPeer failed: %v", err)
	}

	// Lookup by tunnel IP
	found := table.LookupByDstIP(peer.TunnelIP)
	if found != peer {
		t.Errorf("LookupByDstIP(%v) = %v, want %v", peer.TunnelIP, found, peer)
	}

	// Lookup non-existent IP
	notFound := table.LookupByDstIP(netip.MustParseAddr("10.0.0.99"))
	if notFound != nil {
		t.Errorf("LookupByDstIP(non-existent) = %v, want nil", notFound)
	}

	// Lookup with invalid address
	if found := table.LookupByDstIP(netip.Addr{}); found != nil {
		t.Errorf("LookupByDstIP(invalid) should return nil, got %v", found)
	}
}

// TestPeerTableUpdateEndpoint tests endpoint update atomicity
func TestPeerTableUpdateEndpoint(t *testing.T) {
	table := NewPeerTable()

	peer := &Peer{
		ID:       1,
		Name:     "test",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	if err := table.AddPeer(peer); err != nil {
		t.Fatalf("AddPeer failed: %v", err)
	}

	addr1 := netip.MustParseAddrPort("192.168.1.100:51820")
	addr2 := netip.MustParseAddrPort("10.0.0.50:12345")

	// Set initial endpoint
	table.UpdateEndpoint(peer, addr1)

	if got := peer.GetEndpoint(); got != addr1 {
		t.Errorf("after UpdateEndpoint, peer endpoint = %v, want %v", got, addr1)
	}
	if found := table.LookupByAddr(addr1); found != peer {
		t.Error("addr1 should map to peer")
	}

	// Update to new endpoint
	table.UpdateEndpoint(peer, addr2)

	if got := peer.GetEndpoint(); got != addr2 {
		t.Errorf("after second UpdateEndpoint, peer endpoint = %v, want %v", got, addr2)
	}
	if found := table.LookupByAddr(addr2); found != peer {
		t.Error("addr2 should map to peer")
	}
	if found := table.LookupByAddr(addr1); found != nil {
		t.Error("addr1 should no longer map to peer")
	}
}

// TestPeerTableRemovePeer tests peer removal
func TestPeerTableRemovePeer(t *testing.T) {
	table := NewPeerTable()

	peer := &Peer{
		ID:       1,
		Name:     "test",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	if err := table.AddPeer(peer); err != nil {
		t.Fatalf("AddPeer failed: %v", err)
	}

	addr := netip.MustParseAddrPort("192.168.1.100:51820")
	table.UpdateEndpoint(peer, addr)

	// Verify peer is accessible via all lookups
	if table.LookupByID(peer.ID) == nil {
		t.Error("peer should be findable by ID before removal")
	}
	if table.LookupByDstIP(peer.TunnelIP) == nil {
		t.Error("peer should be findable by IP before removal")
	}
	if table.LookupByAddr(addr) == nil {
		t.Error("peer should be findable by addr before removal")
	}

	// Remove peer
	table.RemovePeer(peer)

	// Verify peer is gone from all lookups
	if table.LookupByID(peer.ID) != nil {
		t.Error("peer should not be findable by ID after removal")
	}
	if table.LookupByDstIP(peer.TunnelIP) != nil {
		t.Error("peer should not be findable by IP after removal")
	}
	if table.LookupByAddr(addr) != nil {
		t.Error("peer should not be findable by addr after removal")
	}

	if got := table.Count(); got != 0 {
		t.Errorf("Count() after removal = %d, want 0", got)
	}
}

// TestPeerTableGetAllPeers tests retrieving all peers
func TestPeerTableGetAllPeers(t *testing.T) {
	table := NewPeerTable()

	peer1 := &Peer{ID: 1, Name: "peer1", TunnelIP: netip.MustParseAddr("10.0.0.2")}
	peer2 := &Peer{ID: 2, Name: "peer2", TunnelIP: netip.MustParseAddr("10.0.0.3")}
	peer3 := &Peer{ID: 3, Name: "peer3", TunnelIP: netip.MustParseAddr("10.0.0.4")}

	table.AddPeer(peer1)
	table.AddPeer(peer2)
	table.AddPeer(peer3)

	peers := table.GetAllPeers()

	if len(peers) != 3 {
		t.Errorf("GetAllPeers() returned %d peers, want 3", len(peers))
	}

	// Verify all peers are present (order doesn't matter)
	found := make(map[uint16]bool)
	for _, p := range peers {
		found[p.ID] = true
	}

	if !found[1] || !found[2] || !found[3] {
		t.Error("GetAllPeers() missing some peers")
	}
}

// TestRouteByAllowedIPs tests routing based on AllowedIPs
func TestRouteByAllowedIPs(t *testing.T) {
	peer1 := &Peer{
		ID:   1,
		Name: "peer1",
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
		},
	}

	peer2 := &Peer{
		ID:   2,
		Name: "peer2",
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.0/24"),
		},
	}

	peer3 := &Peer{
		ID:   3,
		Name: "peer3",
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("192.168.0.0/16"), // Less specific than peer2
		},
	}

	peers := []*Peer{peer1, peer2, peer3}

	tests := []struct {
		name string
		dst  string
		want *Peer
	}{
		{"exact /32 match", "10.0.0.2", peer1},
		{"no match", "10.0.0.3", nil},
		{"specific subnet match", "192.168.1.100", peer2},
		{"less specific subnet match", "192.168.2.100", peer3},
		{"prefer more specific", "192.168.1.50", peer2}, // Should pick peer2 over peer3
		{"invalid IP", "", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dst netip.Addr
			if tt.dst != "" {
				dst = netip.MustParseAddr(tt.dst)
			}

			got := RouteByAllowedIPs(dst, peers)
			if got != tt.want {
				gotName := "nil"
				wantName := "nil"
				if got != nil {
					gotName = got.Name
				}
				if tt.want != nil {
					wantName = tt.want.Name
				}
				t.Errorf("RouteByAllowedIPs(%s) = %s, want %s", tt.dst, gotName, wantName)
			}
		})
	}
}

// TestRouteByAllowedIPsWithTable tests table-based routing
func TestRouteByAllowedIPsWithTable(t *testing.T) {
	table := NewPeerTable()

	peer1 := &Peer{
		ID:       1,
		Name:     "peer1",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.2/32"),
		},
	}

	peer2 := &Peer{
		ID:       2,
		Name:     "peer2",
		TunnelIP: netip.MustParseAddr("10.0.0.3"),
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("192.168.0.0/16"),
		},
	}

	table.AddPeer(peer1)
	table.AddPeer(peer2)

	tests := []struct {
		name string
		dst  string
		want *Peer
	}{
		{"fast path /32", "10.0.0.2", peer1},
		{"slow path subnet", "192.168.1.100", peer2},
		{"no match", "8.8.8.8", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := netip.MustParseAddr(tt.dst)
			got := RouteByAllowedIPsWithTable(dst, table)

			if got != tt.want {
				gotName := "nil"
				wantName := "nil"
				if got != nil {
					gotName = got.Name
				}
				if tt.want != nil {
					wantName = tt.want.Name
				}
				t.Errorf("RouteByAllowedIPsWithTable(%s) = %s, want %s", tt.dst, gotName, wantName)
			}
		})
	}
}

// TestPeerConcurrentAccess tests thread-safety with the race detector
func TestPeerConcurrentAccess(t *testing.T) {
	peer := &Peer{
		ID:   1,
		Name: "concurrent-test",
	}

	var wg sync.WaitGroup
	iterations := 100

	// Concurrent state updates
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			peer.SetState(StateEstablished)
			_ = peer.GetState()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			peer.SetState(StateHandshake)
			_ = peer.GetState()
		}
	}()

	// Concurrent endpoint updates
	wg.Add(2)
	go func() {
		defer wg.Done()
		addr := netip.MustParseAddrPort("192.168.1.100:51820")
		for i := 0; i < iterations; i++ {
			peer.SetEndpoint(addr)
			_ = peer.GetEndpoint()
		}
	}()
	go func() {
		defer wg.Done()
		addr := netip.MustParseAddrPort("10.0.0.50:12345")
		for i := 0; i < iterations; i++ {
			peer.SetEndpoint(addr)
			_ = peer.GetEndpoint()
		}
	}()

	// Concurrent timestamp updates
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			peer.SetLastRecv(time.Now())
			_ = peer.GetLastRecv()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			peer.UpdateActivity()
		}
	}()

	wg.Wait()
}

// TestPeerTableConcurrentAccess tests PeerTable thread-safety
func TestPeerTableConcurrentAccess(t *testing.T) {
	table := NewPeerTable()

	// Pre-populate with some peers
	for i := uint16(1); i <= 10; i++ {
		peer := &Peer{
			ID:       i,
			Name:     "peer-" + string(rune('0'+i)),
			TunnelIP: netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}),
		}
		table.AddPeer(peer)
	}

	var wg sync.WaitGroup
	iterations := 100

	// Concurrent lookups by ID
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			_ = table.LookupByID(1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			_ = table.LookupByID(5)
		}
	}()

	// Concurrent endpoint updates
	wg.Add(2)
	go func() {
		defer wg.Done()
		peer := table.LookupByID(1)
		addr := netip.MustParseAddrPort("192.168.1.1:51820")
		for i := 0; i < iterations; i++ {
			table.UpdateEndpoint(peer, addr)
		}
	}()
	go func() {
		defer wg.Done()
		peer := table.LookupByID(2)
		addr := netip.MustParseAddrPort("192.168.1.2:51820")
		for i := 0; i < iterations; i++ {
			table.UpdateEndpoint(peer, addr)
		}
	}()

	// Concurrent GetAllPeers
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			_ = table.GetAllPeers()
		}
	}()

	wg.Wait()
}

// TestEndpointRoaming tests the endpoint roaming scenario
func TestEndpointRoaming(t *testing.T) {
	table := NewPeerTable()

	peer := &Peer{
		ID:       1,
		Name:     "roaming-peer",
		TunnelIP: netip.MustParseAddr("10.0.0.2"),
	}

	table.AddPeer(peer)

	// Simulate peer roaming between different addresses
	addresses := []string{
		"192.168.1.100:51820",
		"10.0.0.50:12345",
		"172.16.0.10:9999",
	}

	for _, addrStr := range addresses {
		addr := netip.MustParseAddrPort(addrStr)
		table.UpdateEndpoint(peer, addr)

		// Verify new address works
		if found := table.LookupByAddr(addr); found != peer {
			t.Errorf("after roaming to %s, LookupByAddr failed", addrStr)
		}

		// Verify peer's endpoint is updated
		if got := peer.GetEndpoint(); got != addr {
			t.Errorf("after roaming to %s, peer endpoint = %v", addrStr, got)
		}
	}

	// Verify only the last address is mapped
	lastAddr := netip.MustParseAddrPort(addresses[len(addresses)-1])
	if found := table.LookupByAddr(lastAddr); found != peer {
		t.Error("last address should still map to peer")
	}

	// Old addresses should not map anymore
	oldAddr := netip.MustParseAddrPort(addresses[0])
	if found := table.LookupByAddr(oldAddr); found != nil {
		t.Error("old address should not map to peer after roaming")
	}
}
