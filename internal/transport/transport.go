package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Common errors
var (
	ErrClosed        = errors.New("transport is closed")
	ErrInvalidAddr   = errors.New("invalid address")
	ErrTimeout       = errors.New("operation timed out")
	ErrWriteTooLarge = errors.New("write data too large")
)

// Transport wraps a UDP connection for multi-peer communication.
// A single Transport instance can communicate with multiple remote peers.
type Transport struct {
	conn   *net.UDPConn
	closed bool
	mu     sync.RWMutex
}

// NewTransport creates a new Transport that listens on the specified address.
// This is typically used by servers that accept connections from multiple clients.
// The listenAddr should be in the format "ip:port" (e.g., ":8080" or "0.0.0.0:8080").
func NewTransport(listenAddr string) (*Transport, error) {
	// Parse the listen address
	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address: %w", err)
	}

	// Create UDP connection
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on UDP: %w", err)
	}

	return &Transport{
		conn:   conn,
		closed: false,
	}, nil
}

// NewTransportDialer creates a new Transport for client-side communication.
// The serverAddr parameter is not used for binding but can be used for validation.
// The transport will bind to a random local port and can send to any address.
func NewTransportDialer(serverAddr string) (*Transport, error) {
	// Validate server address format
	_, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid server address: %w", err)
	}

	// Listen on a random local port (":0" means any available port)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, fmt.Errorf("failed to create UDP connection: %w", err)
	}

	return &Transport{
		conn:   conn,
		closed: false,
	}, nil
}

// ReadFrom reads a packet from the transport.
// Returns the data, the source address, and any error.
// This method blocks until data is available or an error occurs.
func (t *Transport) ReadFrom() ([]byte, netip.AddrPort, error) {
	t.mu.RLock()
	if t.closed {
		t.mu.RUnlock()
		return nil, netip.AddrPort{}, ErrClosed
	}
	conn := t.conn
	t.mu.RUnlock()

	// Allocate buffer for receiving data
	// UDP packet max size is 65507 bytes (65535 - 8 byte UDP header - 20 byte IP header)
	buf := make([]byte, 65536)

	n, addr, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		// Check if transport was closed
		t.mu.RLock()
		closed := t.closed
		t.mu.RUnlock()

		if closed {
			return nil, netip.AddrPort{}, ErrClosed
		}

		// Check for timeout
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return nil, netip.AddrPort{}, ErrTimeout
		}

		return nil, netip.AddrPort{}, fmt.Errorf("read failed: %w", err)
	}

	// Return a slice containing only the received data
	return buf[:n], addr, nil
}

// WriteTo sends data to the specified address.
// Returns an error if the write fails or if the transport is closed.
func (t *Transport) WriteTo(data []byte, addr netip.AddrPort) error {
	if len(data) == 0 {
		return nil
	}

	// UDP practical limit
	if len(data) > 65507 {
		return ErrWriteTooLarge
	}

	t.mu.RLock()
	if t.closed {
		t.mu.RUnlock()
		return ErrClosed
	}
	conn := t.conn
	t.mu.RUnlock()

	// Validate address
	if !addr.IsValid() {
		return ErrInvalidAddr
	}

	_, err := conn.WriteToUDPAddrPort(data, addr)
	if err != nil {
		// Check if transport was closed
		t.mu.RLock()
		closed := t.closed
		t.mu.RUnlock()

		if closed {
			return ErrClosed
		}

		// Check for timeout
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return ErrTimeout
		}

		return fmt.Errorf("write failed: %w", err)
	}

	return nil
}

// SetReadBuffer sets the size of the operating system's receive buffer
// associated with the connection.
// A larger buffer can help prevent packet loss under high load.
// Typical values are 212992 (208KB) or higher for high-throughput applications.
func (t *Transport) SetReadBuffer(bytes int) error {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.closed {
		return ErrClosed
	}

	if err := t.conn.SetReadBuffer(bytes); err != nil {
		return fmt.Errorf("failed to set read buffer: %w", err)
	}

	return nil
}

// SetWriteBuffer sets the size of the operating system's transmit buffer
// associated with the connection.
// A larger buffer can improve throughput for bulk transfers.
// Typical values are 212992 (208KB) or higher for high-throughput applications.
func (t *Transport) SetWriteBuffer(bytes int) error {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.closed {
		return ErrClosed
	}

	if err := t.conn.SetWriteBuffer(bytes); err != nil {
		return fmt.Errorf("failed to set write buffer: %w", err)
	}

	return nil
}

// SetReadDeadline sets the deadline for future ReadFrom calls.
// A zero value for t means ReadFrom will not time out.
func (t *Transport) SetReadDeadline(deadline time.Time) error {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.closed {
		return ErrClosed
	}

	if err := t.conn.SetReadDeadline(deadline); err != nil {
		return fmt.Errorf("failed to set read deadline: %w", err)
	}

	return nil
}

// SetWriteDeadline sets the deadline for future WriteTo calls.
// A zero value for t means WriteTo will not time out.
func (t *Transport) SetWriteDeadline(deadline time.Time) error {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.closed {
		return ErrClosed
	}

	if err := t.conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("failed to set write deadline: %w", err)
	}

	return nil
}

// LocalAddr returns the local network address.
func (t *Transport) LocalAddr() netip.AddrPort {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.closed || t.conn == nil {
		return netip.AddrPort{}
	}

	addr := t.conn.LocalAddr().(*net.UDPAddr)
	return addr.AddrPort()
}

// Close closes the transport and releases all resources.
// After calling Close, all other methods will return ErrClosed.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed {
		return nil
	}

	t.closed = true

	if t.conn != nil {
		if err := t.conn.Close(); err != nil {
			return fmt.Errorf("failed to close connection: %w", err)
		}
	}

	return nil
}

// IsClosed returns true if the transport has been closed.
func (t *Transport) IsClosed() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.closed
}
