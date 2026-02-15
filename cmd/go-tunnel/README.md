# go-tunnel CLI

Command-line interface for the go-tunnel secure VPN tunnel.

## Building

```bash
# Build the binary
go build -o go-tunnel ./cmd/go-tunnel

# Build with version information
go build -ldflags "-X main.GitCommit=$(git rev-parse --short HEAD) -X main.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" -o go-tunnel ./cmd/go-tunnel
```

## Usage

### Basic Usage

```bash
# Show version
./go-tunnel -version

# Show help
./go-tunnel -help

# Run as server
sudo ./go-tunnel -config server.toml

# Run as client
sudo ./go-tunnel -config client.toml
```

### Command-Line Flags

- `-config <path>` - Path to TOML configuration file (required)
- `-version` - Print version information and exit
- `-help` - Show usage information

### Configuration

Configuration is provided via TOML files. See `examples/` directory for complete examples:

- `examples/server.toml` - Multi-client server configuration
- `examples/client.toml` - Client configuration
- `examples/minimal.toml` - Minimal configuration example

### Example Configurations

#### Server Configuration (`examples/server.toml`)

```toml
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"

[[peers]]
name = "client1"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
keepalive = 25
```

#### Client Configuration (`examples/client.toml`)

```toml
mode = "client"
server_addr = "vpn.example.com:4820"
tun_addr = "10.0.0.2/24"

[[peers]]
name = "server"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.1"
allowed_ips = ["0.0.0.0/0"]
```

## Startup Behavior

When started, go-tunnel will:

1. **Parse command-line flags**
2. **Load and validate configuration** from the specified TOML file
3. **Log startup information** including:
   - Version and build information
   - Operating mode (server/client)
   - Listen/server address
   - TUN interface configuration
   - FEC settings
   - Peer information
4. **Create tunnel components** based on mode:
   - Server: Creates UDP listener, TUN device, peer manager
   - Client: Creates UDP socket, TUN device, initiates handshake
5. **Start processing loops** for packet handling
6. **Wait for shutdown signal** (SIGINT/SIGTERM)

## Signal Handling

The CLI handles the following signals for graceful shutdown:

- `SIGINT` (Ctrl+C) - Initiates graceful shutdown
- `SIGTERM` - Initiates graceful shutdown

During shutdown:
1. Logs "Shutting down gracefully..."
2. Stops accepting new packets
3. Closes all peer connections
4. Closes TUN device and UDP socket
5. Waits for all goroutines to finish
6. Exits with code 0

## Error Handling

The CLI exits with different codes based on errors:

- **Exit code 0**: Normal shutdown
- **Exit code 1**: Error occurred (config load, validation, startup, runtime)

### Common Errors

**Config file not found:**
```
Failed to load configuration: failed to read config file: open server.toml: no such file or directory
```

**Invalid config mode:**
```
Failed to load configuration: config validation failed: mode must be 'client' or 'server'
```

**TUN device creation failed (no root):**
```
Failed to create server: failed to create TUN device: operation not permitted
```
*Solution: Run with `sudo`*

**Port already in use:**
```
Failed to start tunnel: failed to bind UDP socket: address already in use
```
*Solution: Change `listen_addr` or stop conflicting process*

## Logging

The CLI uses structured logging with the standard `log` package. All logs include:

- Timestamp
- Log level (implied by prefix)
- Component information
- Message

Example log output:
```
2026/02/14 13:05:47 Loading configuration from: examples/server.toml
2026/02/14 13:05:47 ========================================
2026/02/14 13:05:47 go-tunnel v0.1.0
2026/02/14 13:05:47 ========================================
2026/02/14 13:05:47 Mode: server
2026/02/14 13:05:47 Listen Address: :4820
2026/02/14 13:05:47 TUN Address: 10.0.0.1/24
2026/02/14 13:05:47 TUN MTU: 1500
2026/02/14 13:05:47 Max Segment Payload: 1300 bytes
2026/02/14 13:05:47 FEC: Enabled (4 data + 2 parity shards)
2026/02/14 13:05:47 Keepalive Interval: 25s
2026/02/14 13:05:47 Rekey Interval: 2h0m0s
2026/02/14 13:05:47 Configured Peers: 3
```

## Testing

### Run Unit Tests

```bash
cd cmd/go-tunnel
go test -v
```

### Test Coverage

```bash
go test -cover
```

### Tests Included

1. **Flag Parsing Tests**
   - `-version` flag
   - `-help` flag
   - Missing required `-config` flag

2. **Config Validation Tests**
   - Invalid mode
   - Missing required fields
   - Invalid CIDR notation
   - No peers configured

3. **Config Loading Integration Tests**
   - Valid server config
   - Valid client config
   - Various error conditions

4. **Output Tests**
   - Version information format
   - Usage information format
   - Startup logging format

## Requirements

- **Root/sudo privileges**: Required for TUN device creation
- **Go 1.24+**: For building from source
- **Linux**: TUN device support (or macOS with modifications)

## Troubleshooting

### Issue: "operation not permitted" when creating TUN device

**Cause**: TUN device creation requires root privileges

**Solution**: Run with `sudo`:
```bash
sudo ./go-tunnel -config server.toml
```

### Issue: "address already in use"

**Cause**: Another process is using the configured UDP port

**Solution**:
- Change the port in config: `listen_addr = ":4821"`
- Or stop the conflicting process: `sudo lsof -i :4820`

### Issue: "config validation failed"

**Cause**: Configuration file has errors

**Solution**: Check config against examples and ensure:
- Mode is "client" or "server"
- Required fields are present (listen_addr for server, server_addr for client)
- TUN address is valid CIDR
- PSK is valid hex (64+ chars) or base64 (44+ chars)
- Peer tunnel IPs are within TUN network

## Development

### Project Structure

```
cmd/go-tunnel/
├── main.go           # CLI entry point
├── main_test.go      # CLI tests
└── README.md         # This file
```

### Adding Build Information

To embed git commit and build date at compile time:

```bash
go build -ldflags "\
  -X main.GitCommit=$(git rev-parse --short HEAD) \
  -X main.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o go-tunnel ./cmd/go-tunnel
```

Then `-version` will show:
```
go-tunnel v0.1.0
Git Commit: a1b2c3d
Build Date: 2026-02-14T12:34:56Z
```

## Integration with go-tunnel

The CLI integrates with the following internal packages:

- `internal/config` - Configuration loading and validation
- `internal/tunnel` - Server and client tunnel implementations
- `internal/tun` - TUN device management
- `internal/transport` - UDP transport
- `internal/peer` - Peer management
- `internal/crypto` - Cryptographic operations
- `internal/fec` - Forward error correction
- `internal/segment` - Packet segmentation

## Future Enhancements

Potential improvements for the CLI:

1. **Structured Logging**: Replace `log` with structured logger (e.g., `slog`)
2. **Metrics Export**: Add Prometheus metrics endpoint
3. **Status Command**: Add status/stats reporting
4. **Hot Reload**: Support config reload on SIGHUP
5. **Daemon Mode**: Add systemd integration
6. **Multiple Configs**: Support config.d/ directory
