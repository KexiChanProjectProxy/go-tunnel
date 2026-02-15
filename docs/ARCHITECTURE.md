# go-tunnel Architecture

## Overview

go-tunnel is a secure point-to-point VPN tunnel implementation featuring:

- **ChaCha20-Poly1305 encryption** for data confidentiality and integrity
- **PSK-based handshake** for mutual authentication
- **Forward error correction (FEC)** for packet loss resilience
- **Packet segmentation** for handling MTU constraints
- **Endpoint roaming** for mobile client support
- **Automatic rekeying** for forward secrecy

## System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                          go-tunnel CLI                           │
│                      (cmd/go-tunnel/main.go)                     │
└───────────────────────┬──────────────────────┬───────────────────┘
                        │                      │
                ┌───────▼────────┐     ┌──────▼───────┐
                │     Server      │     │    Client    │
                │  (tunnel/       │     │  (tunnel/    │
                │   server.go)    │     │   client.go) │
                └────────┬────────┘     └──────┬───────┘
                         │                     │
         ┌───────────────┼─────────────────────┼───────────────────┐
         │               │                     │                   │
    ┌────▼─────┐  ┌─────▼────┐  ┌─────────────▼────┐  ┌──────────▼───────┐
    │ Config   │  │   Peer   │  │    Handshake     │  │   Crypto/FEC/    │
    │ (config/ │  │ (peer/   │  │   (handshake/    │  │   Segment        │
    │)         │  │ table.go)│  │    handshake.go) │  │   Processing     │
    └──────────┘  └──────────┘  └──────────────────┘  └──────────────────┘
                         │                     │
         ┌───────────────┴─────────────────────┴───────────────────┐
         │                                                          │
    ┌────▼───────┐                                       ┌─────────▼────┐
    │    TUN     │                                       │  Transport   │
    │  Device    │                                       │     (UDP)    │
    │  (tun/)    │                                       │ (transport/) │
    └────────────┘                                       └──────────────┘
         │                                                          │
         │                                                          │
    ┌────▼────────┐                                      ┌─────────▼────┐
    │   Kernel    │                                      │   Network    │
    │  Network    │◄────────────────────────────────────►│              │
    │   Stack     │          Encrypted Tunnel           │              │
    └─────────────┘                                      └──────────────┘
```

## Component Interaction Flow

### 1. Initialization Flow

```
main() → Load Config → Validate → Create Server/Client
                                        │
                                        ├──→ Create TUN Device
                                        ├──→ Create UDP Transport
                                        ├──→ Create Peer Manager
                                        ├──→ Initialize FEC Encoder/Decoder
                                        └──→ Create Segmenter/Reassembly Table
```

### 2. Handshake Flow (Client-Initiated)

```
Client                          Server
  │                               │
  ├──── HandshakeInit ────────────►│
  │    [PeerID, ClientNonce,      │
  │     HMAC(PSK, ClientNonce)]   │
  │                               │
  │                               ├─→ Verify HMAC
  │                               ├─→ Generate ServerNonce
  │                               │
  │◄───── HandshakeResp ──────────┤
  │     [ServerNonce,             │
  │      HMAC(PSK, Client|Server)]│
  │                               │
  ├─→ Verify HMAC                 │
  │                               │
  ├─→ Derive Keys                 ├─→ Derive Keys
  │   Salt = ClientNonce||ServerNonce
  │   C2S_Key = HKDF(PSK, Salt, "c2s")
  │   S2C_Key = HKDF(PSK, Salt, "s2c")
  │                               │
  ├──── Encrypted Data ───────────►│
  │                               │
  │◄───── Encrypted Data ─────────┤
  │                               │
```

### 3. Outbound Packet Flow (TUN → Network)

```
TUN Device
    │
    ├─→ Read IP Packet
    │
    ▼
Routing (Peer Lookup)
    │
    ├─→ Find Peer by Dest IP (AllowedIPs)
    │
    ▼
Segmentation
    │
    ├─→ Split packet into fragments (if > MTU)
    │   Fragment: [PacketID | FragIdx | FragCount | Data]
    │
    ▼
FEC Encoding (if enabled)
    │
    ├─→ Encode fragments into data+parity shards
    │   Shard: [GroupID | ShardIdx | ShardCount | SegmentData]
    │
    ▼
Encryption (ChaCha20-Poly1305)
    │
    ├─→ Encrypt each shard with counter
    │   [Counter(8B) | Ciphertext | AuthTag(16B)]
    │
    ▼
Wire Protocol
    │
    ├─→ Add tunnel header
    │   [Version | Type | PeerID | Flags] + Encrypted Payload
    │
    ▼
UDP Transport
    │
    └─→ Send to peer's endpoint address
```

### 4. Inbound Packet Flow (Network → TUN)

```
UDP Transport
    │
    ├─→ Receive packet from network
    │
    ▼
Wire Protocol
    │
    ├─→ Parse tunnel header
    ├─→ Identify peer by source address (with roaming)
    │
    ▼
Type Dispatch
    │
    ├─→ TypeHandshakeInit    → Handshake Handler
    ├─→ TypeHandshakeResp    → Handshake Handler
    ├─→ TypeData             → Data Pipeline (below)
    ├─→ TypeKeepalive        → Update last_recv timestamp
    └─→ TypeRekey            → Rekey Handler
                              │
                              ▼
                        Decryption (ChaCha20-Poly1305)
                              │
                              ├─→ Extract counter
                              ├─→ Decrypt and verify auth tag
                              │
                              ▼
                        FEC Decoding (if enabled)
                              │
                              ├─→ Insert shard into group
                              ├─→ Reconstruct when enough shards received
                              │
                              ▼
                        Reassembly
                              │
                              ├─→ Insert fragment
                              ├─→ Reassemble when all fragments received
                              │
                              ▼
                        Routing Validation
                              │
                              ├─→ Check dest IP is in peer's AllowedIPs
                              │
                              ▼
                        TUN Device
                              │
                              └─→ Write IP packet to kernel
```

## Wire Protocol Specification

### Tunnel Header (4 bytes)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Version    |     Type      |          Peer ID              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Version (1 byte):  Protocol version (currently 1)
Type (1 byte):     Message type:
                   0 = HandshakeInit
                   1 = HandshakeResp
                   2 = Data
                   3 = Keepalive
                   4 = Rekey
Peer ID (2 bytes): Identifies the peer (0-65535)
```

### Segment Header (8 bytes)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          Packet ID                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Fragment Index       |        Fragment Count         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Packet ID (4 bytes):      Unique ID for the original IP packet
Fragment Index (2 bytes): Index of this fragment (0-based)
Fragment Count (2 bytes): Total number of fragments
```

### FEC Header (8 bytes)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Group ID                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Shard Index          |         Shard Count           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Group ID (4 bytes):       Unique ID for this FEC group
Shard Index (2 bytes):    Index of this shard (0-based)
Shard Count (2 bytes):    Total number of shards (data + parity)
```

### Complete Data Packet Structure

```
┌──────────────────────────────────────────────────────────────┐
│ Tunnel Header (4 bytes)                                      │
├──────────────────────────────────────────────────────────────┤
│ Counter (8 bytes)                                            │
├──────────────────────────────────────────────────────────────┤
│ Encrypted Payload:                                           │
│   ┌──────────────────────────────────────────────────────┐  │
│   │ FEC Header (8 bytes) - if FEC enabled                │  │
│   ├──────────────────────────────────────────────────────┤  │
│   │ Segment Header (8 bytes)                             │  │
│   ├──────────────────────────────────────────────────────┤  │
│   │ IP Packet Fragment Data (variable)                   │  │
│   └──────────────────────────────────────────────────────┘  │
├──────────────────────────────────────────────────────────────┤
│ Auth Tag (16 bytes) - part of ChaCha20-Poly1305             │
└──────────────────────────────────────────────────────────────┘
```

## Security Model

### Threat Model

**Assumptions:**
- Pre-shared keys are distributed securely out-of-band
- Endpoints can verify peer identity through PSK
- Network may be hostile (eavesdropping, tampering, replay)

**Protections:**

1. **Confidentiality**: ChaCha20-Poly1305 AEAD encryption
   - 256-bit keys derived via HKDF
   - Unique counter per packet (prevents key reuse)

2. **Integrity**: Poly1305 authentication tag
   - Protects against tampering
   - Detects corruption

3. **Authentication**: PSK-based handshake
   - HMAC verification of nonces
   - Mutual authentication (both peers verify PSK)

4. **Replay Protection**: Counter-based
   - Each packet has unique counter
   - Recipient tracks counter window
   - Out-of-window packets rejected

5. **Forward Secrecy**: Automatic rekeying
   - New session keys derived periodically (default: 2h)
   - Old keys securely discarded

### Key Derivation

```
Handshake:
  ClientNonce = Random(32 bytes)
  ServerNonce = Random(32 bytes)
  Salt = ClientNonce || ServerNonce

Key Derivation (HKDF-SHA256):
  C2S_Key = HKDF(PSK, Salt, "client-to-server")
  S2C_Key = HKDF(PSK, Salt, "server-to-client")
  Auth_Key = HKDF(PSK, Salt, "authentication")

AEAD Cipher:
  ChaCha20-Poly1305 with domain-separated nonces:
  - Client→Server: Nonce = "C2S\0" || Counter
  - Server→Client: Nonce = "S2C\0" || Counter
```

### Counter Management

- **64-bit counter** per direction (send/recv)
- **Rekey trigger**: When send counter exceeds 2^60 (prevents wraparound)
- **Replay window**: 256 packets (configurable)

## Performance Characteristics

### Throughput

Based on benchmarks (Intel Xeon Gold 6138 @ 2.00GHz):

- **Encryption**: ~388,000 packets/sec (~2,574 ns/packet)
- **Decryption**: ~389,000 packets/sec (~2,567 ns/packet)
- **FEC Encoding**: ~114,000 groups/sec (~8,789 ns/group of 4 data shards)
- **Segmentation**: ~270,000 packets/sec (~3,707 ns/packet)

### Latency

**Per-packet latency breakdown:**

```
Outbound:
  TUN Read:         ~10-100 μs (kernel)
  Routing:          <1 μs
  Segmentation:     ~4 μs
  FEC Encoding:     ~9 μs (if enabled)
  Encryption:       ~3 μs
  Wire Encoding:    <1 μs
  UDP Send:         ~10-100 μs (kernel)
  ─────────────────────────
  Total:            ~40-225 μs

Inbound:
  UDP Receive:      ~10-100 μs (kernel)
  Wire Decode:      <1 μs
  Decryption:       ~3 μs
  FEC Decoding:     ~9 μs (if enabled)
  Reassembly:       <1 μs
  Routing Check:    <1 μs
  TUN Write:        ~10-100 μs (kernel)
  ─────────────────────────
  Total:            ~35-215 μs
```

**Round-trip latency overhead:** ~80-450 μs (excluding network delay)

### Memory Usage

**Per-peer overhead:**

```
Peer struct:        ~200 bytes
Session keys:       96 bytes (3x 32-byte keys)
Reassembly table:   ~4 KB (sliding window, 256 packets)
FEC decoder:        ~16 KB (per active group)
─────────────────────────
Total per peer:     ~20 KB (baseline) + FEC state
```

**Buffer pools** (pre-allocated):

- Packet buffers: 4 pools (256B, 512B, 1500B, 9000B)
- Reduces GC pressure via `sync.Pool`

### Packet Overhead

**Header overhead per packet:**

```
Without FEC:
  Tunnel Header:    4 bytes
  Counter:          8 bytes
  Segment Header:   8 bytes
  Auth Tag:         16 bytes
  ─────────────────────────
  Total:            36 bytes

With FEC (4 data + 2 parity):
  Tunnel Header:    4 bytes
  Counter:          8 bytes
  FEC Header:       8 bytes
  Segment Header:   8 bytes
  Auth Tag:         16 bytes
  Parity overhead:  +50% (2/4 redundancy)
  ─────────────────────────
  Total:            44 bytes + 50% data overhead
```

## Scalability

### Server Capacity

**Theoretical limits:**

- **Max peers**: 65,535 (uint16 peer ID)
- **Memory per 1,000 peers**: ~20 MB (baseline)
- **Goroutines per peer**: 0 (event-driven, shared I/O loops)

**Practical limits** (tested on single core):

- **Throughput**: ~100 Mbps per peer (encryption bottleneck)
- **Concurrent peers**: 100+ (memory bound, not CPU bound)
- **Packet rate**: ~30,000 pps aggregate (1500-byte packets)

### Client Capacity

- **Single server connection**: One peer (by design)
- **Throughput**: Limited by encryption (~100 Mbps)
- **Latency**: Network RTT + ~500 μs processing overhead

## Error Handling

### Packet Loss Recovery

1. **FEC (Forward Error Correction)**:
   - Recovers from up to `parity_shards` lost packets per group
   - Default: 4 data + 2 parity (can lose 2/6)
   - Trade-off: 50% bandwidth overhead for resilience

2. **Transport-level**:
   - UDP is lossy (no retransmission)
   - Upper layers (TCP over tunnel) handle retransmission
   - FEC reduces need for retransmission

### Connection Failure Modes

1. **Endpoint roaming**:
   - Peer IP changes → update endpoint on next packet
   - Transparent to application layer

2. **Keepalive timeout**:
   - No packets received for N seconds → mark peer expired
   - Attempt re-handshake on next outbound packet

3. **Handshake failure**:
   - PSK mismatch → reject with HMAC failure
   - Timeout → retry with exponential backoff

4. **Decryption failure**:
   - Invalid auth tag → drop packet silently
   - Counter out of window → drop (replay protection)

## Configuration

### Server Mode

```toml
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"
tun_mtu = 1500
max_segment_payload = 1300

fec_enabled = true
fec_data_shards = 4
fec_parity_shards = 2

keepalive_interval = "25s"
rekey_interval = "2h"

[[peers]]
name = "client1"
psk = "hex-encoded-32-byte-key"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32", "192.168.1.0/24"]
keepalive = 25
```

### Client Mode

```toml
mode = "client"
server_addr = "vpn.example.com:4820"
tun_addr = "10.0.0.2/24"
tun_mtu = 1400
max_segment_payload = 1200

fec_enabled = true
fec_data_shards = 5
fec_parity_shards = 3

keepalive_interval = "30s"
rekey_interval = "1h30m"

[[peers]]
name = "server"
psk = "hex-encoded-32-byte-key"
tunnel_ip = "10.0.0.1"
allowed_ips = ["0.0.0.0/0"]  # Route all traffic through tunnel
keepalive = 0  # Server initiates keepalive
```

## Future Enhancements

### Protocol

- [ ] **Perfect Forward Secrecy**: Ephemeral key exchange (Noise protocol)
- [ ] **Post-Quantum**: Add post-quantum KEM (Kyber)
- [ ] **Congestion Control**: QUIC-style congestion control
- [ ] **Multi-path**: Bonding multiple links (cellular + WiFi)

### Performance

- [ ] **Zero-copy I/O**: io_uring on Linux
- [ ] **Batching**: Send multiple packets in single syscall
- [ ] **CPU Pinning**: Pin goroutines to CPU cores
- [ ] **SIMD**: Vectorized ChaCha20 (AVX2/NEON)

### Features

- [ ] **NAT Traversal**: STUN/TURN support
- [ ] **Load Balancing**: Multiple server endpoints
- [ ] **Observability**: Prometheus metrics, structured logging
- [ ] **Dynamic Config**: Hot-reload without restart
- [ ] **WebUI**: Status dashboard

### Security

- [ ] **Certificate-based auth**: X.509 certificates alongside PSK
- [ ] **Hardware Security**: PKCS#11 for key storage
- [ ] **Audit Logging**: Comprehensive security event log
- [ ] **Rate Limiting**: DDoS protection

## References

- **ChaCha20-Poly1305**: [RFC 8439](https://tools.ietf.org/html/rfc8439)
- **HKDF**: [RFC 5869](https://tools.ietf.org/html/rfc5869)
- **Reed-Solomon FEC**: [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon)
- **TUN/TAP**: [songgao/water](https://github.com/songgao/water)
