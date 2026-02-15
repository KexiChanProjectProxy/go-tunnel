# go-tunnel Overhead Analysis

## Protocol Stack Overview

The go-tunnel protocol adds multiple layers of overhead to the original IP packets transmitted through the TUN interface. Understanding this overhead is crucial for configuring the `max_segment_payload` parameter and avoiding fragmentation.

## Protocol Layer Breakdown

### Layer Structure (Outbound: TUN → UDP)

```
┌─────────────────────────────────────────────────────────────────┐
│ Original IP Packet from TUN                                     │
│ (e.g., 1500 bytes for standard Ethernet MTU)                    │
└─────────────────────────────────────────────────────────────────┘
                          ↓ Segmentation
┌─────────────────────────────────────────────────────────────────┐
│ SegHeader (4B) + Fragment Data (≤ MaxSegmentPayload)           │
│ - PacketID: 16 bits                                             │
│ - FragIdx: 8 bits                                               │
│ - FragCount: 8 bits                                             │
└─────────────────────────────────────────────────────────────────┘
                          ↓ FEC Encoding (if enabled)
┌─────────────────────────────────────────────────────────────────┐
│ FECHeader (4B) + SegHeader (4B) + Fragment Data                 │
│ - GroupID: 16 bits                                              │
│ - ShardIdx: 8 bits                                              │
│ - ShardCount: 8 bits                                            │
└─────────────────────────────────────────────────────────────────┘
                          ↓ Encryption
┌─────────────────────────────────────────────────────────────────┐
│ Counter (8B) + Ciphertext + GCM Tag (16B)                       │
│ - Counter: 64 bits (nonce component)                            │
│ - GCM Tag: 128 bits (authentication tag)                        │
└─────────────────────────────────────────────────────────────────┘
                          ↓ Tunnel Encapsulation
┌─────────────────────────────────────────────────────────────────┐
│ TunnelHeader (4B) + Counter (8B) + Ciphertext (includes tag)    │
│ - Version: 4 bits                                               │
│ - Type: 4 bits                                                  │
│ - PeerID: 16 bits                                               │
│ - Flags: 8 bits                                                 │
└─────────────────────────────────────────────────────────────────┘
                          ↓ UDP/IP Transmission
┌─────────────────────────────────────────────────────────────────┐
│ IPv4 (20B) + UDP (8B) + Tunnel Packet                           │
│ OR                                                              │
│ IPv6 (40B) + UDP (8B) + Tunnel Packet                           │
└─────────────────────────────────────────────────────────────────┘
```

## Overhead Calculation (IPv4)

### Fixed Overhead Components

| Layer | Component | Size | Notes |
|-------|-----------|------|-------|
| **Tunnel Protocol** | TunnelHeader | 4 bytes | Version, Type, PeerID, Flags |
| | Counter | 8 bytes | Nonce for AEAD |
| | GCM Tag | 16 bytes | AES-GCM authentication tag |
| **Segmentation** | SegHeader | 4 bytes | PacketID, FragIdx, FragCount |
| **FEC (optional)** | FECHeader | 4 bytes | GroupID, ShardIdx, ShardCount |
| **Transport** | IPv4 Header | 20 bytes | Standard IPv4 (no options) |
| | UDP Header | 8 bytes | Standard UDP |

### Total Overhead Per Configuration

#### Without FEC (Default)
```
Total Overhead = TunnelHeader + Counter + GCMTag + SegHeader + IPv4 + UDP
               = 4 + 8 + 16 + 4 + 20 + 8
               = 60 bytes
```

#### With FEC Enabled
```
Total Overhead = TunnelHeader + Counter + GCMTag + FECHeader + SegHeader + IPv4 + UDP
               = 4 + 8 + 16 + 4 + 4 + 20 + 8
               = 64 bytes
```

## Maximum Payload Calculations

### For IPv4 Transport (20-byte IP header)

#### MTU 1500 (Standard Ethernet)

**Without FEC:**
```
UDP Payload Size = MTU - IPv4Header - UDPHeader
                 = 1500 - 20 - 8
                 = 1472 bytes

Available for Encrypted Data = 1472 - TunnelHeader - Counter
                             = 1472 - 4 - 8
                             = 1460 bytes

Available for Plaintext = 1460 - GCMTag - SegHeader
                        = 1460 - 16 - 4
                        = 1440 bytes

Maximum TUN Payload Without Segmentation = 1440 bytes
```

**With FEC:**
```
Available for Plaintext = 1460 - GCMTag - FECHeader - SegHeader
                        = 1460 - 16 - 4 - 4
                        = 1436 bytes

Maximum TUN Payload Without Segmentation = 1436 bytes
```

#### MTU 1492 (Common for PPPoE)

**Without FEC:**
```
UDP Payload Size = 1492 - 20 - 8 = 1464 bytes
Available for Encrypted Data = 1464 - 4 - 8 = 1452 bytes
Available for Plaintext = 1452 - 16 - 4 = 1432 bytes

Maximum TUN Payload Without Segmentation = 1432 bytes
```

**With FEC:**
```
Available for Plaintext = 1452 - 16 - 4 - 4 = 1428 bytes

Maximum TUN Payload Without Segmentation = 1428 bytes
```

## Summary Table: Maximum Payload Without Segmentation

| MTU | Transport | FEC Disabled | FEC Enabled |
|-----|-----------|--------------|-------------|
| **1500** | IPv4 | **1440 bytes** | **1436 bytes** |
| **1492** | IPv4 | **1432 bytes** | **1428 bytes** |
| 1500 | IPv6 | 1420 bytes | 1416 bytes |
| 1492 | IPv6 | 1412 bytes | 1408 bytes |

## Overhead Percentage Analysis

### MTU 1500, FEC Disabled
```
Overhead per packet = 60 bytes
Useful payload = 1440 bytes
Overhead % = 60 / 1500 = 4.0%
```

### MTU 1500, FEC Enabled
```
Overhead per packet = 64 bytes
Useful payload = 1436 bytes
Overhead % = 64 / 1500 = 4.27%
```

**Note:** FEC adds additional overhead through redundant parity shards. With default 4+2 configuration, you send 6 shards for every 4 data shards, resulting in **50% additional bandwidth** for redundancy.

## Configuration Recommendations

### For MTU 1500 (Standard Ethernet)

**Without FEC:**
```toml
tun_mtu = 1500
max_segment_payload = 1440  # Maximum single-fragment payload
```

**With FEC:**
```toml
tun_mtu = 1500
max_segment_payload = 1436  # Maximum single-fragment payload
fec_enabled = true
fec_data_shards = 4
fec_parity_shards = 2
```

**Conservative (allows headroom for VLAN tags, etc.):**
```toml
tun_mtu = 1500
max_segment_payload = 1400  # Default in code
```

### For MTU 1492 (PPPoE Networks)

**Without FEC:**
```toml
tun_mtu = 1492
max_segment_payload = 1432  # Maximum single-fragment payload
```

**With FEC:**
```toml
tun_mtu = 1492
max_segment_payload = 1428  # Maximum single-fragment payload
fec_enabled = true
```

**Conservative:**
```toml
tun_mtu = 1492
max_segment_payload = 1392  # Extra headroom
```

## Avoiding Segmentation

To avoid fragmentation at both the tunnel level and the network level:

1. **Set TUN MTU properly**: Match your network's MTU (typically 1500 or 1492)
2. **Calculate max_segment_payload**: Use the formulas above
3. **Account for FEC**: Subtract 4 additional bytes if FEC is enabled
4. **Add safety margin**: Subtract 32-40 bytes for VLAN tags, IP options, etc.

### Recommended Safe Values

For maximum compatibility across various networks:

```toml
# Standard Ethernet (MTU 1500)
tun_mtu = 1500
max_segment_payload = 1400  # 40-byte safety margin

# PPPoE (MTU 1492)
tun_mtu = 1492
max_segment_payload = 1392  # 40-byte safety margin
```

## Detailed Overhead Breakdown Example

### Sending a 100-byte ping packet over MTU 1500, no FEC

```
Original Packet (TUN):        100 bytes (IPv4 + ICMP)
After Segmentation:           104 bytes (SegHeader + data)
After Encryption:             120 bytes (Counter + ciphertext + GCM tag)
After Tunnel Header:          124 bytes (TunnelHeader + encrypted payload)
UDP Datagram:                 132 bytes (UDP header + tunnel packet)
IP Packet on Wire:            152 bytes (IPv4 header + UDP datagram)

Total Overhead = 152 - 100 = 52 bytes (52%)
```

### Sending a 1440-byte packet (maximum without segmentation), no FEC

```
Original Packet (TUN):        1440 bytes
After Segmentation:           1444 bytes (SegHeader + data)
After Encryption:             1460 bytes (Counter + ciphertext + GCM tag)
After Tunnel Header:          1464 bytes (TunnelHeader + encrypted payload)
UDP Datagram:                 1472 bytes (UDP header + tunnel packet)
IP Packet on Wire:            1492 bytes (IPv4 header + UDP datagram)

Total Overhead = 1492 - 1440 = 52 bytes (3.6%)

NOTE: 1492 + Ethernet overhead (14B) = 1506 bytes
If network MTU is exactly 1500, this will fragment!
Use max_segment_payload = 1432 to fit in 1500-byte MTU.
```

## Performance Implications

### Bandwidth Overhead

- **Baseline (no FEC)**: ~3.6-4.0% overhead for large packets
- **With FEC (4+2)**: ~54% total overhead (4% protocol + 50% FEC redundancy)
- **Small packets**: Higher percentage overhead (up to 52% for ping)

### Recommended Optimizations

1. **Disable FEC on stable links**: Save 50% bandwidth if packet loss is negligible
2. **Tune FEC ratios**: Use 8+2 instead of 4+2 for better efficiency on lossy links
3. **Increase max_segment_payload**: Reduce segmentation overhead for large packets
4. **Use IPv4 transport**: Save 20 bytes per packet vs IPv6

### Latency Considerations

- **FEC batching**: Adds delay waiting for enough packets to form a group
- **Segmentation**: Adds reassembly delay for large packets
- **Encryption**: Minimal latency (AES-GCM hardware accelerated)

## Verification Commands

To verify the actual overhead in your deployment:

```bash
# On server
sudo tcpdump -i eth0 'udp port 51820' -vv -n

# Send a ping from client
ping -c 1 -s 100 10.0.0.1

# Check captured packet size on server
# Should see ~152 bytes for 100-byte ping (IPv4, no FEC)
```

## Constants Reference

From `internal/wire/wire.go`:
```go
TunnelHeaderSize = 4   // Version|Type|PeerID|Flags
CounterSize      = 8   // 64-bit counter for AEAD nonce
FECHeaderSize    = 4   // GroupID|ShardIdx|ShardCount
SegHeaderSize    = 4   // PacketID|FragIdx|FragCount
GCMTagSize       = 16  // AES-GCM authentication tag
```

From network stack:
```
IPv4 Header      = 20  // No options
IPv6 Header      = 40  // No extension headers
UDP Header       = 8   // Standard
```

## Conclusion

For **IPv4 over MTU 1500 without FEC**, configure:
```toml
max_segment_payload = 1432
```
This ensures packets fit in standard 1500-byte MTU with 8 bytes safety margin.

For **IPv4 over MTU 1492 without FEC**, configure:
```toml
max_segment_payload = 1424
```
This ensures packets fit in PPPoE 1492-byte MTU with 8 bytes safety margin.

The default value of 1300 bytes provides excellent compatibility across all networks with substantial overhead margin.
