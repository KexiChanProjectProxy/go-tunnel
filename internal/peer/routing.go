package peer

import (
	"net/netip"
)

// RouteByAllowedIPs finds the peer that can route to the given destination IP
// based on AllowedIPs configuration.
//
// Algorithm:
// 1. First check for exact /32 matches (most specific)
// 2. Then find the most specific subnet match (longest prefix match)
//
// Returns nil if no peer can route to the destination.
func RouteByAllowedIPs(dst netip.Addr, peers []*Peer) *Peer {
	if !dst.IsValid() {
		return nil
	}

	var bestMatch *Peer
	var bestPrefixLen int = -1

	for _, peer := range peers {
		for _, prefix := range peer.AllowedIPs {
			if prefix.Contains(dst) {
				prefixLen := prefix.Bits()

				// Prefer more specific matches (longer prefix)
				if prefixLen > bestPrefixLen {
					bestMatch = peer
					bestPrefixLen = prefixLen
				}
			}
		}
	}

	return bestMatch
}

// RouteByAllowedIPsWithTable is a convenience wrapper that uses PeerTable
// to route based on AllowedIPs. It combines fast /32 lookup with subnet routing.
func RouteByAllowedIPsWithTable(dst netip.Addr, table *PeerTable) *Peer {
	if !dst.IsValid() || table == nil {
		return nil
	}

	// Fast path: try exact /32 match via byIP map
	if peer := table.LookupByDstIP(dst); peer != nil {
		// Verify the peer actually allows this IP
		if peer.IsAllowedIP(dst) {
			return peer
		}
	}

	// Slow path: check all peers for subnet matches
	// This handles cases where AllowedIPs contains subnets larger than /32
	peers := table.GetAllPeers()
	return RouteByAllowedIPs(dst, peers)
}
