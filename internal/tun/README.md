# TUN Device Package

This package provides a cross-platform TUN device wrapper for go-tunnel.

## Features

- Cross-platform support (Linux and macOS)
- Configurable MTU (68-65535 bytes, default 1500)
- IP address and netmask configuration
- Thread-safe operations
- Graceful cleanup

## Platform Support

### Linux
Uses `github.com/vishvananda/netlink` for device configuration.

### macOS
Uses `ifconfig` and `route` commands for device configuration.

## Usage

```go
import "go-tunnel/internal/tun"

// Create a TUN device with IP configuration
config := tun.Config{
    MTU:     1400,
    IP:      net.ParseIP("10.0.0.1"),
    Netmask: net.IPv4Mask(255, 255, 255, 0),
}

dev, err := tun.NewDevice(config)
if err != nil {
    log.Fatal(err)
}
defer dev.Close()

// Read IP packets
buf := make([]byte, dev.MTU()+20)
n, err := dev.Read(buf)

// Write IP packets
n, err = dev.Write(packet)

// Update MTU
err = dev.SetMTU(1280)
```

## Testing

Tests require root privileges to create TUN devices:

```bash
# Run tests with sudo
sudo -E go test -v ./internal/tun/

# Tests will skip if not run as root
go test ./internal/tun/  # All tests will be skipped
```

## Implementation Details

- Uses `github.com/songgao/water` for cross-platform TUN device creation
- Automatically brings interface up after configuration
- Thread-safe with mutex protection for all operations
- Returns `io.EOF` when operating on closed devices
- Platform-specific configuration in `tun_linux.go` and `tun_darwin.go`
