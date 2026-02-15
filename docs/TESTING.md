# Testing Guide

This document describes how to run tests, benchmarks, and integration tests for go-tunnel.

## Table of Contents

- [Quick Start](#quick-start)
- [Unit Tests](#unit-tests)
- [Integration Tests](#integration-tests)
- [Benchmarks](#benchmarks)
- [Coverage Reports](#coverage-reports)
- [CI/CD Integration](#cicd-integration)
- [Writing Tests](#writing-tests)
- [Troubleshooting](#troubleshooting)

## Quick Start

```bash
# Run all unit tests
make test

# Run integration tests (may require sudo)
make test-integration

# Run benchmarks
make bench

# Generate coverage report
make coverage
```

## Unit Tests

Unit tests cover individual components and functions without requiring system privileges or network access.

### Running Unit Tests

```bash
# Run all unit tests with verbose output
go test -v ./...

# Run tests with race detector
go test -race ./...

# Run tests for a specific package
go test -v ./internal/crypto

# Run a specific test
go test -v ./internal/crypto -run TestDeriveKeys

# Run with coverage
go test -cover ./...
```

### Using Make

```bash
# Run all unit tests (includes race detector and coverage)
make test

# Run tests in short mode (skip slow tests)
make test-short
```

### Test Organization

```
go-tunnel/
├── internal/
│   ├── config/
│   │   └── config_test.go         # Config parsing and validation tests
│   ├── crypto/
│   │   └── crypto_test.go         # Cryptographic function tests
│   ├── fec/
│   │   └── fec_test.go            # FEC encoding/decoding tests
│   ├── handshake/
│   │   └── handshake_test.go      # Handshake protocol tests
│   ├── peer/
│   │   ├── peer_test.go           # Peer state management tests
│   │   ├── table_test.go          # Peer table lookup tests
│   │   └── session_test.go        # Session key management tests
│   ├── segment/
│   │   └── segment_test.go        # Segmentation/reassembly tests
│   ├── transport/
│   │   └── transport_test.go      # UDP transport tests
│   ├── tun/
│   │   └── tun_test.go            # TUN device tests
│   └── wire/
│       └── wire_test.go           # Wire protocol encoding tests
├── cmd/go-tunnel/
│   └── main_test.go               # CLI entry point tests
└── tests/
    └── integration_test.go        # End-to-end integration tests
```

## Integration Tests

Integration tests validate the complete system behavior, including component interactions.

### Prerequisites

Some integration tests require:

- **Root/sudo privileges**: For TUN device creation
- **Network access**: For UDP socket creation
- **Build tag**: Tests are tagged with `//go:build integration`

### Running Integration Tests

```bash
# Run integration tests
go test -v -tags=integration ./tests/

# Run with timeout (recommended)
go test -v -tags=integration -timeout 30s ./tests/

# Run specific integration test
go test -v -tags=integration ./tests/ -run TestHandshakeIntegration

# Run with sudo (if TUN device tests are added)
sudo go test -v -tags=integration ./tests/
```

### Using Make

```bash
# Run all integration tests
make test-integration
```

### Available Integration Tests

1. **TestHandshakeIntegration**
   - Tests complete client-server handshake
   - Verifies PSK authentication
   - Validates key derivation

2. **TestPacketFlowIntegration**
   - Tests full packet encryption/decryption pipeline
   - Validates segmentation and reassembly
   - Verifies end-to-end data integrity

3. **TestFECRecoveryIntegration**
   - Tests FEC encoding and decoding
   - Simulates packet loss scenarios
   - Verifies successful recovery

4. **TestMultiPeerRouting**
   - Tests peer routing by AllowedIPs
   - Validates multi-peer scenarios
   - Checks correct peer selection

5. **TestEndpointRoaming**
   - Tests dynamic endpoint updates
   - Validates roaming support
   - Verifies endpoint cache updates

6. **TestKeepaliveIntegration**
   - Tests keepalive mechanism
   - Validates packet format
   - Verifies transmission and reception

### Skipping Integration Tests

Integration tests respect the `-short` flag:

```bash
# Skip integration tests
go test -short ./...
```

## Benchmarks

Benchmarks measure performance of critical paths.

### Running Benchmarks

```bash
# Run all benchmarks
go test -tags=integration -bench=. ./tests/

# Run benchmarks with memory statistics
go test -tags=integration -bench=. -benchmem ./tests/

# Run specific benchmark
go test -tags=integration -bench=BenchmarkPacketEncryption ./tests/

# Run with custom duration
go test -tags=integration -bench=. -benchtime=5s ./tests/

# Run and save results
go test -tags=integration -bench=. ./tests/ > bench-results.txt
```

### Using Make

```bash
# Run all benchmarks with memory stats
make bench
```

### Available Benchmarks

1. **BenchmarkPacketEncryption**
   - Measures encryption throughput
   - 1300-byte payload (typical MTU)

2. **BenchmarkPacketDecryption**
   - Measures decryption throughput
   - Includes authentication verification

3. **BenchmarkFECEncode**
   - Measures FEC encoding performance
   - 4 data + 2 parity shards

4. **BenchmarkSegmentation**
   - Measures packet segmentation speed
   - 4096-byte packets

### Example Benchmark Results

```
BenchmarkPacketEncryption-80    891916      2574 ns/op    2048 B/op    2 allocs/op
BenchmarkPacketDecryption-80    419346      2567 ns/op    2048 B/op    2 allocs/op
BenchmarkFECEncode-80           133214      8789 ns/op   10240 B/op    8 allocs/op
BenchmarkSegmentation-80        300728      3707 ns/op    4096 B/op    4 allocs/op
```

**Interpretation:**
- **ns/op**: Nanoseconds per operation (lower is better)
- **B/op**: Bytes allocated per operation
- **allocs/op**: Number of allocations per operation

## Coverage Reports

### Generating Coverage

```bash
# Generate coverage profile
go test -coverprofile=coverage.out ./...

# View coverage summary
go tool cover -func=coverage.out

# Generate HTML report
go tool cover -html=coverage.out -o coverage.html

# Open in browser
xdg-open coverage.html  # Linux
open coverage.html      # macOS
```

### Using Make

```bash
# Generate coverage report (automatically opens HTML)
make coverage
```

### Coverage Goals

Target coverage by package:

- **crypto**: >90% (critical security component)
- **handshake**: >90% (critical security component)
- **wire**: >85% (protocol encoding)
- **fec**: >80% (error recovery)
- **segment**: >80% (data integrity)
- **config**: >80% (validation logic)
- **peer**: >75% (state management)
- **transport**: >70% (I/O paths)
- **tun**: >60% (platform-specific)

## CI/CD Integration

### GitHub Actions Example

Create `.github/workflows/ci.yml`:

```yaml
name: CI

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Set up Go
        uses: actions/setup-go@v4
        with:
          go-version: '1.24'

      - name: Cache Go modules
        uses: actions/cache@v3
        with:
          path: ~/go/pkg/mod
          key: ${{ runner.os }}-go-${{ hashFiles('**/go.sum') }}
          restore-keys: |
            ${{ runner.os }}-go-

      - name: Download dependencies
        run: go mod download

      - name: Run fmt check
        run: test -z $(gofmt -l .)

      - name: Run vet
        run: go vet ./...

      - name: Run unit tests
        run: go test -v -race -coverprofile=coverage.out ./...

      - name: Upload coverage to Codecov
        uses: codecov/codecov-action@v3
        with:
          files: ./coverage.out

  integration:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Set up Go
        uses: actions/setup-go@v4
        with:
          go-version: '1.24'

      - name: Run integration tests
        run: go test -v -tags=integration -timeout 30s ./tests/

  benchmark:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Set up Go
        uses: actions/setup-go@v4
        with:
          go-version: '1.24'

      - name: Run benchmarks
        run: go test -tags=integration -bench=. -benchmem ./tests/ > bench-results.txt

      - name: Upload benchmark results
        uses: actions/upload-artifact@v3
        with:
          name: benchmark-results
          path: bench-results.txt
```

### Using Make for CI

```bash
# Run all CI checks
make ci

# Run CI with integration tests
make ci-integration
```

### GitLab CI Example

Create `.gitlab-ci.yml`:

```yaml
image: golang:1.24

stages:
  - test
  - integration
  - benchmark

before_script:
  - go mod download

test:
  stage: test
  script:
    - go fmt ./...
    - go vet ./...
    - go test -v -race -coverprofile=coverage.out ./...
  coverage: '/coverage: \d+.\d+% of statements/'
  artifacts:
    reports:
      coverage_report:
        coverage_format: cobertura
        path: coverage.xml

integration:
  stage: integration
  script:
    - go test -v -tags=integration -timeout 30s ./tests/
  only:
    - main
    - develop

benchmark:
  stage: benchmark
  script:
    - go test -tags=integration -bench=. -benchmem ./tests/ > bench-results.txt
  artifacts:
    paths:
      - bench-results.txt
  only:
    - main
```

## Writing Tests

### Unit Test Example

```go
package crypto

import (
    "bytes"
    "testing"
)

func TestDeriveKeys(t *testing.T) {
    // Setup
    var psk [32]byte
    copy(psk[:], "test-psk-12345678901234567890")

    salt := make([]byte, 64)
    copy(salt, "test-salt-for-key-derivation")

    // Execute
    c2sKey, s2cKey, authKey, err := DeriveKeys(psk, salt)

    // Assert
    if err != nil {
        t.Fatalf("DeriveKeys failed: %v", err)
    }

    // Keys should be different
    if bytes.Equal(c2sKey[:], s2cKey[:]) {
        t.Error("C2S and S2C keys should be different")
    }

    // Keys should not be zero
    var zero [32]byte
    if bytes.Equal(c2sKey[:], zero[:]) {
        t.Error("C2S key should not be zero")
    }
}
```

### Integration Test Example

```go
//go:build integration
// +build integration

package tests

import (
    "testing"
    "time"
)

func TestFullPipeline(t *testing.T) {
    if testing.Short() {
        t.Skip("Skipping integration test in short mode")
    }

    // Setup server and client
    server := setupTestServer(t)
    defer server.Close()

    client := setupTestClient(t, server.Addr())
    defer client.Close()

    // Perform handshake
    if err := client.Handshake(); err != nil {
        t.Fatalf("Handshake failed: %v", err)
    }

    // Send test packet
    testData := []byte("test packet")
    if err := client.Send(testData); err != nil {
        t.Fatalf("Send failed: %v", err)
    }

    // Receive and verify
    received, err := server.Receive(time.Second)
    if err != nil {
        t.Fatalf("Receive failed: %v", err)
    }

    if !bytes.Equal(received, testData) {
        t.Errorf("Data mismatch: got %v, want %v", received, testData)
    }
}
```

### Benchmark Example

```go
func BenchmarkEncryption(b *testing.B) {
    // Setup
    var key [32]byte
    cipher, _ := NewAEADCipher(key, [4]byte{'T', 'E', 'S', 'T'})

    payload := make([]byte, 1300)

    // Reset timer after setup
    b.ResetTimer()

    // Run benchmark
    for i := 0; i < b.N; i++ {
        _, err := cipher.Seal(uint64(i), nil, payload)
        if err != nil {
            b.Fatal(err)
        }
    }
}
```

### Table-Driven Tests

```go
func TestConfigValidation(t *testing.T) {
    tests := []struct {
        name        string
        config      *Config
        expectError bool
        errorMsg    string
    }{
        {
            name: "valid server config",
            config: &Config{
                Mode: "server",
                ListenAddr: ":4820",
                TunAddr: "10.0.0.1/24",
                Peers: []PeerConfig{
                    {Name: "client1", PSK: validPSK, TunnelIP: "10.0.0.2"},
                },
            },
            expectError: false,
        },
        {
            name: "invalid mode",
            config: &Config{
                Mode: "router",
                TunAddr: "10.0.0.1/24",
            },
            expectError: true,
            errorMsg: "mode must be 'client' or 'server'",
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            err := tt.config.Validate()

            if tt.expectError {
                if err == nil {
                    t.Error("Expected error but got none")
                } else if !strings.Contains(err.Error(), tt.errorMsg) {
                    t.Errorf("Expected error containing %q, got %q",
                        tt.errorMsg, err.Error())
                }
            } else if err != nil {
                t.Errorf("Unexpected error: %v", err)
            }
        })
    }
}
```

## Troubleshooting

### Common Issues

#### 1. "Permission denied" when running integration tests

**Problem**: TUN device creation requires root privileges

**Solution**:
```bash
# Run with sudo
sudo go test -v -tags=integration ./tests/

# Or skip TUN-requiring tests
go test -v -tags=integration ./tests/ -short
```

#### 2. "Build tag missing" - integration tests not running

**Problem**: Forgot to specify `-tags=integration`

**Solution**:
```bash
# Correct
go test -v -tags=integration ./tests/

# Wrong (tests will be skipped)
go test -v ./tests/
```

#### 3. Race detector reports data races

**Problem**: Concurrent access without proper locking

**Solution**:
```bash
# Identify the race
go test -race ./internal/peer

# Fix by adding mutex protection
```

#### 4. Tests timeout

**Problem**: Default 10-minute timeout too short for slow CI

**Solution**:
```bash
# Increase timeout
go test -timeout 30m ./...

# Or optimize slow tests
```

#### 5. Coverage report shows 0%

**Problem**: Test files not in same package

**Solution**:
```go
// Use same package name
package crypto  // Not crypto_test
```

### Test Debugging

```bash
# Verbose output
go test -v ./internal/crypto

# Show test names without running
go test -v -run=NONE ./...

# Run only failed tests (requires go 1.20+)
go test -failfast ./...

# Print all logs (even passing tests)
go test -v ./... 2>&1 | tee test.log

# Debug specific test
dlv test ./internal/crypto -- -test.run TestDeriveKeys
```

### Performance Profiling

```bash
# CPU profiling
go test -cpuprofile=cpu.prof -bench=. ./tests/
go tool pprof cpu.prof

# Memory profiling
go test -memprofile=mem.prof -bench=. ./tests/
go tool pprof mem.prof

# Block profiling
go test -blockprofile=block.prof -bench=. ./tests/
go tool pprof block.prof
```

## Best Practices

1. **Run tests before commits**
   ```bash
   make check test
   ```

2. **Use table-driven tests** for multiple scenarios

3. **Test error paths** not just happy paths

4. **Avoid sleeps** in tests - use channels/synchronization

5. **Clean up resources** with `defer`

6. **Use test helpers** for common setup

7. **Keep tests fast** - mock slow dependencies

8. **Test concurrency** with race detector

9. **Document test purpose** with clear names

10. **Maintain test coverage** >70% overall

## Resources

- [Go Testing Package](https://pkg.go.dev/testing)
- [Table-Driven Tests](https://github.com/golang/go/wiki/TableDrivenTests)
- [Go Test Comments](https://golang.org/cmd/go/#hdr-Testing_flags)
- [Advanced Testing Tips](https://go.dev/blog/subtests)
