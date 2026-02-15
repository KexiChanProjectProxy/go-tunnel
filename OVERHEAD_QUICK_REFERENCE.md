# Quick Answer: Maximum Payload Without Segmentation

## IPv4 Transport

### MTU 1500 (Standard Ethernet)
- **FEC Disabled**: **1440 bytes** maximum payload
- **FEC Enabled**: **1436 bytes** maximum payload

### MTU 1492 (PPPoE)
- **FEC Disabled**: **1432 bytes** maximum payload
- **FEC Enabled**: **1428 bytes** maximum payload

## Protocol Overhead Breakdown

### Without FEC (60 bytes total overhead)
```
Transport Layer:
  IPv4 Header:     20 bytes
  UDP Header:       8 bytes

Tunnel Layer:
  TunnelHeader:     4 bytes
  Counter:          8 bytes
  GCM Tag:         16 bytes
  SegHeader:        4 bytes
                  --------
  Total:           60 bytes
```

### With FEC (64 bytes total overhead)
```
Transport Layer:
  IPv4 Header:     20 bytes
  UDP Header:       8 bytes

Tunnel Layer:
  TunnelHeader:     4 bytes
  Counter:          8 bytes
  GCM Tag:         16 bytes
  FECHeader:        4 bytes  ← Additional overhead
  SegHeader:        4 bytes
                  --------
  Total:           64 bytes
```

## Calculation Formula

```
Max Payload = MTU - IPv4(20) - UDP(8) - TunnelHdr(4) - Counter(8) - GCMTag(16) - [FECHdr(4)] - SegHdr(4)
```

### For MTU 1500, No FEC:
```
1500 - 20 - 8 - 4 - 8 - 16 - 4 = 1440 bytes
```

### For MTU 1492, No FEC:
```
1492 - 20 - 8 - 4 - 8 - 16 - 4 = 1432 bytes
```

### For MTU 1500, With FEC:
```
1500 - 20 - 8 - 4 - 8 - 16 - 4 - 4 = 1436 bytes
```

### For MTU 1492, With FEC:
```
1492 - 20 - 8 - 4 - 8 - 16 - 4 - 4 = 1428 bytes
```

## Configuration Recommendations

```toml
# For MTU 1500, no FEC (maximum efficiency)
tun_mtu = 1500
max_segment_payload = 1440

# For MTU 1492, no FEC (PPPoE)
tun_mtu = 1492
max_segment_payload = 1432

# Conservative (current default, works everywhere)
tun_mtu = 1500
max_segment_payload = 1300  # 140 bytes safety margin
```

See `docs/OVERHEAD_ANALYSIS.md` for detailed analysis.
