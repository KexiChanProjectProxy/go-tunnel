package transport

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestNewTransport tests creating a server transport
func TestNewTransport(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	addr := tr.LocalAddr()
	if !addr.IsValid() {
		t.Errorf("expected valid local address, got invalid")
	}
	if !addr.Addr().IsLoopback() {
		t.Errorf("expected loopback address, got %v", addr.Addr())
	}
}

// TestNewTransportDialer tests creating a client transport
func TestNewTransportDialer(t *testing.T) {
	tr, err := NewTransportDialer("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("failed to create dialer transport: %v", err)
	}
	defer tr.Close()

	addr := tr.LocalAddr()
	if !addr.IsValid() {
		t.Errorf("expected valid local address, got invalid")
	}
}

// TestInvalidAddress tests error handling for invalid addresses
func TestInvalidAddress(t *testing.T) {
	// Test invalid listen address
	_, err := NewTransport("invalid:address:format")
	if err == nil {
		t.Error("expected error for invalid listen address, got nil")
	}

	// Test invalid server address for dialer
	_, err = NewTransportDialer("invalid:address:format")
	if err == nil {
		t.Error("expected error for invalid server address, got nil")
	}
}

// TestBasicSendReceive tests basic communication between two transports
func TestBasicSendReceive(t *testing.T) {
	// Create server transport
	server, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	defer server.Close()

	serverAddr := server.LocalAddr()

	// Create client transport
	client, err := NewTransportDialer("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer client.Close()

	// Send data from client to server
	testData := []byte("Hello, Server!")
	if err := client.WriteTo(testData, serverAddr); err != nil {
		t.Fatalf("client write failed: %v", err)
	}

	// Receive data on server
	data, addr, err := server.ReadFrom()
	if err != nil {
		t.Fatalf("server read failed: %v", err)
	}

	if string(data) != string(testData) {
		t.Errorf("expected %q, got %q", testData, data)
	}

	// Send response from server to client
	responseData := []byte("Hello, Client!")
	if err := server.WriteTo(responseData, addr); err != nil {
		t.Fatalf("server write failed: %v", err)
	}

	// Receive response on client
	data, _, err = client.ReadFrom()
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}

	if string(data) != string(responseData) {
		t.Errorf("expected %q, got %q", responseData, data)
	}
}

// TestMultiplePeers tests a server handling multiple concurrent clients
func TestMultiplePeers(t *testing.T) {
	// Create server
	server, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	defer server.Close()

	serverAddr := server.LocalAddr()

	const numClients = 10
	var wg sync.WaitGroup
	wg.Add(numClients)

	// Create multiple clients
	for i := 0; i < numClients; i++ {
		go func(clientID int) {
			defer wg.Done()

			client, err := NewTransportDialer("127.0.0.1:8080")
			if err != nil {
				t.Errorf("client %d: failed to create: %v", clientID, err)
				return
			}
			defer client.Close()

			// Send unique message
			msg := []byte("Client " + string(rune('0'+clientID)))
			if err := client.WriteTo(msg, serverAddr); err != nil {
				t.Errorf("client %d: write failed: %v", clientID, err)
				return
			}

			// Wait for response
			data, _, err := client.ReadFrom()
			if err != nil {
				t.Errorf("client %d: read failed: %v", clientID, err)
				return
			}

			expected := "Echo: " + string(msg)
			if string(data) != expected {
				t.Errorf("client %d: expected %q, got %q", clientID, expected, data)
			}
		}(i)
	}

	// Server receives from all clients and echoes back
	receivedCount := 0
	for receivedCount < numClients {
		data, addr, err := server.ReadFrom()
		if err != nil {
			t.Errorf("server read failed: %v", err)
			break
		}

		// Echo back with prefix
		response := append([]byte("Echo: "), data...)
		if err := server.WriteTo(response, addr); err != nil {
			t.Errorf("server write failed: %v", err)
		}

		receivedCount++
	}

	wg.Wait()
}

// TestWriteToInvalidAddress tests error handling for invalid destination addresses
func TestWriteToInvalidAddress(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	// Try to write to invalid address
	invalidAddr := netip.AddrPort{}
	err = tr.WriteTo([]byte("test"), invalidAddr)
	if err != ErrInvalidAddr {
		t.Errorf("expected ErrInvalidAddr, got %v", err)
	}
}

// TestWriteTooLarge tests error handling for oversized packets
func TestWriteTooLarge(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	// Create data larger than UDP max size
	largeData := make([]byte, 70000)
	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8080)

	err = tr.WriteTo(largeData, addr)
	if err != ErrWriteTooLarge {
		t.Errorf("expected ErrWriteTooLarge, got %v", err)
	}
}

// TestCloseTransport tests that operations fail after closing
func TestCloseTransport(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}

	// Close the transport
	if err := tr.Close(); err != nil {
		t.Errorf("close failed: %v", err)
	}

	// Verify IsClosed returns true
	if !tr.IsClosed() {
		t.Error("expected IsClosed to return true after Close")
	}

	// Try to read (should fail)
	_, _, err = tr.ReadFrom()
	if err != ErrClosed {
		t.Errorf("expected ErrClosed on read after close, got %v", err)
	}

	// Try to write (should fail)
	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8080)
	err = tr.WriteTo([]byte("test"), addr)
	if err != ErrClosed {
		t.Errorf("expected ErrClosed on write after close, got %v", err)
	}

	// Close again should not error
	if err := tr.Close(); err != nil {
		t.Errorf("second close failed: %v", err)
	}
}

// TestSetBufferSizes tests buffer size configuration
func TestSetBufferSizes(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	// Set read buffer
	if err := tr.SetReadBuffer(212992); err != nil {
		t.Errorf("SetReadBuffer failed: %v", err)
	}

	// Set write buffer
	if err := tr.SetWriteBuffer(212992); err != nil {
		t.Errorf("SetWriteBuffer failed: %v", err)
	}

	// Try setting buffer on closed transport
	tr.Close()
	if err := tr.SetReadBuffer(212992); err != ErrClosed {
		t.Errorf("expected ErrClosed, got %v", err)
	}
	if err := tr.SetWriteBuffer(212992); err != ErrClosed {
		t.Errorf("expected ErrClosed, got %v", err)
	}
}

// TestReadTimeout tests read timeout handling
func TestReadTimeout(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	// Set a short read deadline
	deadline := time.Now().Add(100 * time.Millisecond)
	if err := tr.SetReadDeadline(deadline); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}

	// Try to read (should timeout)
	start := time.Now()
	_, _, err = tr.ReadFrom()
	duration := time.Since(start)

	if err != ErrTimeout {
		t.Errorf("expected ErrTimeout, got %v", err)
	}

	// Verify timeout happened around the deadline
	if duration < 50*time.Millisecond || duration > 200*time.Millisecond {
		t.Errorf("timeout duration unexpected: %v", duration)
	}
}

// TestWriteTimeout tests write timeout handling
func TestWriteTimeout(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	// Set write deadline
	deadline := time.Now().Add(1 * time.Second)
	if err := tr.SetWriteDeadline(deadline); err != nil {
		t.Fatalf("SetWriteDeadline failed: %v", err)
	}

	// Normal write should succeed within deadline
	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 9999)
	if err := tr.WriteTo([]byte("test"), addr); err != nil {
		t.Errorf("write within deadline failed: %v", err)
	}
}

// TestEmptyWrite tests writing empty data
func TestEmptyWrite(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8080)

	// Writing empty data should succeed (no-op)
	if err := tr.WriteTo([]byte{}, addr); err != nil {
		t.Errorf("empty write failed: %v", err)
	}

	if err := tr.WriteTo(nil, addr); err != nil {
		t.Errorf("nil write failed: %v", err)
	}
}

// TestConcurrentReadWrite tests concurrent reads and writes on the same transport
func TestConcurrentReadWrite(t *testing.T) {
	server, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	defer server.Close()

	serverAddr := server.LocalAddr()

	client, err := NewTransportDialer("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	defer client.Close()

	const numMessages = 100
	var wg sync.WaitGroup
	wg.Add(2)

	// Client writer
	go func() {
		defer wg.Done()
		for i := 0; i < numMessages; i++ {
			msg := []byte{byte(i)}
			if err := client.WriteTo(msg, serverAddr); err != nil {
				t.Errorf("client write failed: %v", err)
				return
			}
			time.Sleep(1 * time.Millisecond)
		}
	}()

	// Server reader
	go func() {
		defer wg.Done()
		received := 0
		for received < numMessages {
			_, _, err := server.ReadFrom()
			if err != nil {
				t.Errorf("server read failed: %v", err)
				return
			}
			received++
		}
	}()

	wg.Wait()
}

// TestLocalAddr tests retrieving the local address
func TestLocalAddr(t *testing.T) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create transport: %v", err)
	}

	addr := tr.LocalAddr()
	if !addr.IsValid() {
		t.Error("expected valid address before close")
	}

	tr.Close()

	addr = tr.LocalAddr()
	if addr.IsValid() {
		t.Error("expected invalid address after close")
	}
}

// BenchmarkWriteTo benchmarks write performance
func BenchmarkWriteTo(b *testing.B) {
	tr, err := NewTransport("127.0.0.1:0")
	if err != nil {
		b.Fatalf("failed to create transport: %v", err)
	}
	defer tr.Close()

	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 9999)
	data := make([]byte, 1400) // Typical MTU size

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = tr.WriteTo(data, addr)
	}
}

// BenchmarkRoundTrip benchmarks full send/receive round trip
func BenchmarkRoundTrip(b *testing.B) {
	server, err := NewTransport("127.0.0.1:0")
	if err != nil {
		b.Fatalf("failed to create server: %v", err)
	}
	defer server.Close()

	serverAddr := server.LocalAddr()

	client, err := NewTransportDialer("127.0.0.1:8080")
	if err != nil {
		b.Fatalf("failed to create client: %v", err)
	}
	defer client.Close()

	data := []byte("benchmark data")

	// Start server echo goroutine
	done := make(chan bool)
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				data, addr, err := server.ReadFrom()
				if err != nil {
					continue
				}
				server.WriteTo(data, addr)
			}
		}
	}()

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		client.WriteTo(data, serverAddr)
		client.ReadFrom()
	}

	close(done)
}
