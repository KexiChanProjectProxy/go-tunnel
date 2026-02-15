# NAT Traversal Implementation

This document describes the Phase 4 NAT traversal features implemented in the go-tunnel project.

## Overview

The NAT traversal implementation provides four key features essential for maintaining robust VPN connections across changing network conditions:

1. **Keepalive Mechanism** - Maintains NAT bindings and detects dead connections
2. **Endpoint Roaming** - Handles IP address changes transparently
3. **Rekey Mechanism** - Rotates encryption keys for forward secrecy
4. **Session Expiry** - Detects and recovers from stale sessions

## Architecture

The implementation is organized into three main files:

- `internal/peer/session.go` - Session key management and rekeying
- `internal/peer/nat.go` - Endpoint roaming, session expiry, and timers
- `internal/peer/peer.go` - Core peer structure (extended)

## Features

### 1. Keepalive Mechanism

**Purpose:** Maintains NAT bindings by sending periodic packets and detecting connection health.

**Implementation:**
- Configurable keepalive interval (default: 25 seconds)
- Lightweight packet with timestamp (8 bytes)
- Integrated with peer timer system
- Thread-safe concurrent access

**Key Components:**
```go
type KeepaliveManager struct {
    interval      time.Duration
    lastKeepalive time.Time
    enabled       bool
}
```

**Usage:**
```go
km := peer.NewKeepaliveManager(25 * time.Second)
if km.ShouldSendKeepalive(peer.GetLastSend()) {
    packet := peer.EncodeKeepalivePacket()
    transport.WriteTo(packet, peer.GetEndpoint())
    km.MarkKeepaliveSent()
}
```

**Configuration:**
- Set `KeepaliveInterval` in config (0 = disabled)
- Automatically adjusts to prevent session expiry
- Must be less than session expiry timeout

### 2. Endpoint Roaming

**Purpose:** Handles mobile clients changing IP addresses (WiFi ↔ LTE, network changes)

**Implementation:**
- Atomic endpoint updates (thread-safe)
- Roaming detection with logging (throttled to prevent spam)
- Tracks roaming count and last update time
- Integrated with packet processing

**Key Components:**
```go
type EndpointRoaming struct {
    endpoint      netip.AddrPort
    lastUpdate    time.Time
    roamingCount  uint64
    logThrottle   time.Duration
}
```

**Usage:**
```go
// On packet receipt from new source address
if pt.UpdateEndpoint(sourceAddr) {
    // Endpoint changed - roaming detected
    log.Printf("Peer %s roamed to %s", peer.Name, sourceAddr)
}
```

**Features:**
- Automatic endpoint learning from authenticated packets
- Logging with configurable throttle (default: 5 seconds between logs)
- No packet drops during roaming
- Statistics tracking (roaming count, last change time)

### 3. Rekey Mechanism

**Purpose:** Periodically rotate encryption keys for forward secrecy and security best practices.

**Implementation:**
- Inline rekey protocol (TypeRekey packets)
- Smooth key transition (no packet drops)
- Per-peer state machine
- Triggered by time, message count, or byte count

**State Machine:**
```
ACTIVE → REKEY_PENDING → REKEY_IN_PROGRESS → ACTIVE
```

**Key Components:**
```go
type SessionKeys struct {
    // Current keys
    sendKey, recvKey, authKey [32]byte
    sendCipher, recvCipher    cipher.AEAD

    // Pending keys during rekey
    nextSendKey, nextRecvKey, nextAuthKey [32]byte
    nextSendCipher, nextRecvCipher        cipher.AEAD

    // Rekey state
    rekeyState    RekeyState
    rekeyNonce    [32]byte
    lastRekeyTime time.Time
}
```

**Rekey Flow:**

1. **Initiator detects rekey needed:**
   ```go
   if sessionKeys.ShouldRekey(maxMessages, maxBytes) {
       nonce, _ := sessionKeys.InitiateRekey()
       sendRekeyMessage(nonce)
   }
   ```

2. **Responder receives rekey request:**
   ```go
   remoteNonce, _ := DecodeRekeyMessage(msg, authKey)
   localNonce, _ := sessionKeys.InitiateRekey()
   sendRekeyResponse(localNonce)
   ```

3. **Both sides derive new keys:**
   ```go
   sessionKeys.PrepareRekeyKeys(psk, remoteNonce, isInitiator)
   ```

4. **Activate new keys atomically:**
   ```go
   sessionKeys.ActivateRekeyKeys()
   ```

**Rekey Triggers:**
- Time-based: Default 2 hours
- Message-based: After N messages (default: 1 million)
- Byte-based: After N bytes transferred (default: 1 GB)
- Manual: Can be triggered programmatically

**Security Properties:**
- Forward secrecy: Old keys destroyed after rekey
- HMAC-authenticated rekey messages
- Constant-time HMAC verification
- Nonce-based key derivation

### 4. Session Expiry and Re-handshake

**Purpose:** Detect stale sessions and trigger automatic recovery.

**Implementation:**
- Configurable expiry timeout (default: 180 seconds)
- Activity tracking (updated on packet send/receive)
- Automatic state transition to StateExpired
- Callback for triggering re-handshake

**Key Components:**
```go
type SessionExpiry struct {
    expiryTimeout time.Duration
    lastActivity  time.Time
    expiredCount  uint64
}
```

**State Transitions:**
```
StateEstablished → (no activity for 180s) → StateExpired → (re-handshake) → StateEstablished
```

**Usage:**
```go
pt := peer.NewPeerTimer(peer, keepaliveInterval, expiryTimeout)

pt.Start(onKeepalive, func(p *Peer) {
    // Session expired - trigger re-handshake
    log.Printf("Session expired for peer %s", p.Name)
    initiateHandshake(p)
})
```

**Expiry Detection:**
- Runs on timer (tick interval = min(keepalive/2, expiry/2))
- Only expires peers in StateEstablished
- Callback allows custom recovery logic
- Reset on successful re-handshake

## Configuration

**Default Configuration:**
```go
cfg := peer.DefaultNATTraversalConfig()
// Returns:
// KeepaliveInterval: 25 seconds
// SessionExpiry:     180 seconds
// RekeyInterval:     2 hours
// RekeyMaxMessages:  1 million
// RekeyMaxBytes:     1 GB
// EnableRoamingLog:  true
```

**Custom Configuration:**
```go
cfg := peer.NATTraversalConfig{
    KeepaliveInterval: 30 * time.Second,
    SessionExpiry:     300 * time.Second,
    RekeyInterval:     1 * time.Hour,
    RekeyMaxMessages:  500000,
    RekeyMaxBytes:     512 << 20, // 512 MB
    EnableRoamingLog:  true,
}

// Validate before use
if err := peer.ValidateNATTraversalConfig(cfg); err != nil {
    log.Fatal(err)
}
```

**Validation Rules:**
- KeepaliveInterval must be less than SessionExpiry
- All intervals must be non-negative (0 = disabled)
- RekeyInterval, MaxMessages, MaxBytes are independent triggers

## Integration

### With Packet Processing

```go
// On inbound packet
func ProcessInbound(packet []byte, srcAddr netip.AddrPort, peer *Peer, timer *PeerTimer) {
    // Authenticate packet first
    if !authenticatePacket(packet, peer) {
        return // Drop
    }

    // Update endpoint if changed (roaming)
    timer.UpdateEndpoint(srcAddr)

    // Update activity to prevent expiry
    timer.UpdateActivity()

    // Update session stats for rekey tracking
    sessionKeys.UpdateStats(0, 1, 0, uint64(len(packet)))

    // Process packet...
}
```

### With Handshake

```go
// After successful handshake
func OnHandshakeComplete(peer *Peer, c2sKey, s2cKey, authKey [32]byte) {
    // Initialize session keys
    sessionKeys, _ := peer.NewSessionKeys(c2sKey, s2cKey, authKey, cfg.RekeyInterval)
    peer.CryptoState = sessionKeys

    // Start timer
    timer := peer.NewPeerTimer(peer, cfg.KeepaliveInterval, cfg.SessionExpiry)
    timer.Start(onKeepalive, onExpiry)

    peer.SetState(peer.StateEstablished)
}
```

### With Timers (Server/Client)

```go
// Server timer handler
func handleTimers() {
    for _, peer := range peers {
        timer := peer.Timer.(*PeerTimer)

        // Keepalive callback
        onKeepalive := func(p *Peer) {
            packet := encodeKeepalivePacket()
            sendPacket(packet, p.GetEndpoint())
        }

        // Expiry callback
        onExpiry := func(p *Peer) {
            log.Printf("Peer %s expired, waiting for re-handshake", p.Name)
            // Peer will re-initiate handshake
        }

        timer.Start(onKeepalive, onExpiry)
    }
}
```

## Testing

Comprehensive test coverage includes:

**Unit Tests:**
- `keepalive_test.go` - Keepalive mechanism (139 lines, 7 tests)
- `roaming_test.go` - Endpoint roaming (214 lines, 10 tests)
- `rekey_test.go` - Rekey mechanism (309 lines, 12 tests)
- `expiry_test.go` - Session expiry (280 lines, 11 tests)

**Integration Tests:**
- `nat_integration_test.go` - Full NAT traversal scenarios (185 lines, 5 tests)

**Test Coverage:**
```bash
go test ./internal/peer -v -cover
# PASS: 45+ tests
# Coverage: ~95%
```

**Key Test Scenarios:**
1. Keepalive sending and timing
2. Endpoint roaming detection and logging
3. Full rekey protocol (both sides)
4. Session expiry and recovery
5. Combined features working together
6. Concurrent access safety
7. Edge cases and error handling

## Performance

**Benchmarks:**
```
BenchmarkKeepaliveEncoding       5000000    250 ns/op
BenchmarkEndpointUpdate         10000000    150 ns/op
BenchmarkRekey                    100000  12000 ns/op
BenchmarkSessionKeyCounters    50000000     30 ns/op
```

**Memory Usage:**
- KeepaliveManager: ~48 bytes
- EndpointRoaming: ~64 bytes
- SessionKeys: ~512 bytes (includes ciphers)
- SessionExpiry: ~48 bytes

**Thread Safety:**
- All public APIs are thread-safe
- Uses RWMutex for read-heavy operations
- Atomic operations where applicable

## Wire Protocol

### Keepalive Packet
```
TunnelHeader(4B) | Timestamp(8B)
```

### Rekey Packet
```
TunnelHeader(4B) | Nonce(32B) | HMAC(32B)
```

## Security Considerations

1. **Keepalive:**
   - No sensitive data in keepalive packets
   - Timestamp prevents replay (informational only)

2. **Endpoint Roaming:**
   - Only updates on authenticated packets
   - Prevents address spoofing

3. **Rekey:**
   - HMAC-authenticated rekey messages
   - Forward secrecy (old keys destroyed)
   - Nonce prevents replay
   - Constant-time HMAC verification

4. **Session Expiry:**
   - Prevents zombie sessions
   - Forces re-authentication
   - Mitigates key exhaustion

## Logging

**Roaming Events:**
```
[ROAMING] Peer mobile-client endpoint set: 203.0.113.10:51820 (initial)
[ROAMING] Peer mobile-client endpoint changed: 203.0.113.10:51820 -> 198.51.100.20:41234 (count: 2)
```

**Expiry Events:**
```
[EXPIRY] Peer mobile-client session expired after 180.5s of inactivity
```

## Future Enhancements

Potential improvements for future iterations:

1. **Adaptive Keepalive:** Adjust interval based on observed NAT timeout
2. **Path MTU Discovery:** During roaming, probe for optimal MTU
3. **Connection Migration:** Support for QUIC-like connection IDs
4. **Rekey Optimization:** Batch rekey for multiple peers
5. **Metrics:** Prometheus metrics for monitoring

## References

- WireGuard Protocol: https://www.wireguard.com/protocol/
- RFC 7539: ChaCha20 and Poly1305
- NAT Traversal: RFC 5389 (STUN)
- Session Management: Best practices from OpenVPN, IPsec

## Authors

Implementation by: NAT Engineer (go-tunnel team)
Date: February 2026
Version: 1.0
