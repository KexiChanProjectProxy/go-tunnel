package tun

import (
	"net"
	"os"
	"testing"
	"time"
)

// requireRoot skips the test if not running as root
func requireRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("This test requires root privileges (run with sudo)")
	}
}

// TestDeviceCreation tests basic device creation and cleanup
func TestDeviceCreation(t *testing.T) {
	requireRoot(t)

	config := Config{
		MTU: DefaultMTU,
	}

	dev, err := NewDevice(config)
	if err != nil {
		t.Fatalf("failed to create device: %v", err)
	}
	defer dev.Close()

	if dev.Name() == "" {
		t.Fatal("device name is empty")
	}

	if dev.MTU() != DefaultMTU {
		t.Fatalf("expected MTU %d, got %d", DefaultMTU, dev.MTU())
	}

	if dev.IsClosed() {
		t.Fatal("device should not be closed")
	}

	// Close the device
	if err := dev.Close(); err != nil {
		t.Fatalf("failed to close device: %v", err)
	}

	if !dev.IsClosed() {
		t.Fatal("device should be closed")
	}

	// Double close should not error
	if err := dev.Close(); err != nil {
		t.Fatalf("double close should not error: %v", err)
	}
}

// TestDeviceWithIPConfig tests device creation with IP configuration
func TestDeviceWithIPConfig(t *testing.T) {
	requireRoot(t)

	ip := net.ParseIP("10.0.0.1")
	netmask := net.IPv4Mask(255, 255, 255, 0)

	config := Config{
		MTU:     1400,
		IP:      ip,
		Netmask: netmask,
	}

	dev, err := NewDevice(config)
	if err != nil {
		t.Fatalf("failed to create device with IP config: %v", err)
	}
	defer dev.Close()

	if dev.MTU() != 1400 {
		t.Fatalf("expected MTU 1400, got %d", dev.MTU())
	}

	t.Logf("Created TUN device %s with IP %s/%d", dev.Name(), ip, 24)
}

// TestMTUValidation tests MTU validation
func TestMTUValidation(t *testing.T) {
	requireRoot(t)

	testCases := []struct {
		name      string
		mtu       int
		shouldErr bool
	}{
		{"minimum valid", MinMTU, false},
		{"default", DefaultMTU, false},
		{"maximum valid", MaxMTU, false},
		{"too small", MinMTU - 1, true},
		{"too large", MaxMTU + 1, true},
		{"zero (uses default)", 0, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{
				MTU: tc.mtu,
			}

			dev, err := NewDevice(config)
			if tc.shouldErr {
				if err == nil {
					dev.Close()
					t.Fatal("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			defer dev.Close()

			expectedMTU := tc.mtu
			if tc.mtu == 0 {
				expectedMTU = DefaultMTU
			}

			if dev.MTU() != expectedMTU {
				t.Fatalf("expected MTU %d, got %d", expectedMTU, dev.MTU())
			}
		})
	}
}

// TestMTUSetting tests setting MTU after device creation
func TestMTUSetting(t *testing.T) {
	requireRoot(t)

	config := Config{
		MTU: DefaultMTU,
	}

	dev, err := NewDevice(config)
	if err != nil {
		t.Fatalf("failed to create device: %v", err)
	}
	defer dev.Close()

	// Set new MTU
	newMTU := 1280
	if err := dev.SetMTU(newMTU); err != nil {
		t.Fatalf("failed to set MTU: %v", err)
	}

	if dev.MTU() != newMTU {
		t.Fatalf("expected MTU %d, got %d", newMTU, dev.MTU())
	}

	// Verify MTU using GetMTU
	actualMTU, err := dev.GetMTU()
	if err != nil {
		t.Fatalf("failed to get MTU: %v", err)
	}

	if actualMTU != newMTU {
		t.Fatalf("GetMTU returned %d, expected %d", actualMTU, newMTU)
	}

	// Test invalid MTU
	if err := dev.SetMTU(100); err == nil {
		t.Fatal("setting invalid MTU should fail")
	}
}

// TestReadWriteOperations tests basic read/write operations
func TestReadWriteOperations(t *testing.T) {
	requireRoot(t)

	ip := net.ParseIP("10.0.1.1")
	netmask := net.IPv4Mask(255, 255, 255, 0)

	config := Config{
		MTU:     DefaultMTU,
		IP:      ip,
		Netmask: netmask,
	}

	dev, err := NewDevice(config)
	if err != nil {
		t.Fatalf("failed to create device: %v", err)
	}
	defer dev.Close()

	// Test that reads and writes don't panic
	// We can't easily test actual data flow without a peer, but we can verify the methods work

	// Create a simple IPv4 ICMP echo request packet to 10.0.1.2
	icmpPacket := []byte{
		0x45, 0x00, 0x00, 0x54, // IP header: version, IHL, TOS, total length
		0x00, 0x00, 0x40, 0x00, // ID, flags, fragment offset
		0x40, 0x01, 0x00, 0x00, // TTL, protocol (ICMP), checksum placeholder
		10, 0, 1, 1, // Source IP: 10.0.1.1
		10, 0, 1, 2, // Dest IP: 10.0.1.2
		0x08, 0x00, 0x00, 0x00, // ICMP type (echo), code, checksum placeholder
		0x00, 0x01, 0x00, 0x01, // ICMP ID, sequence
	}

	// Try to write a packet
	go func() {
		time.Sleep(10 * time.Millisecond)
		_, _ = dev.Write(icmpPacket)
	}()

	// Try to read with timeout
	readDone := make(chan bool)
	go func() {
		buf := make([]byte, dev.MTU()+20) // Extra space for headers
		_, err := dev.Read(buf)
		if err != nil {
			t.Logf("Read returned error (expected): %v", err)
		}
		readDone <- true
	}()

	// Wait briefly for read attempt
	select {
	case <-readDone:
		// Read completed (might have read the packet we wrote, or timed out)
	case <-time.After(100 * time.Millisecond):
		// Timeout is okay - we're just testing that the operations don't panic
	}

	t.Logf("Read/Write operations completed without panic")
}

// TestClosedDeviceOperations tests operations on closed device
func TestClosedDeviceOperations(t *testing.T) {
	requireRoot(t)

	config := Config{
		MTU: DefaultMTU,
	}

	dev, err := NewDevice(config)
	if err != nil {
		t.Fatalf("failed to create device: %v", err)
	}

	// Close the device
	if err := dev.Close(); err != nil {
		t.Fatalf("failed to close device: %v", err)
	}

	// Try to read from closed device
	buf := make([]byte, 1500)
	_, err = dev.Read(buf)
	if err == nil {
		t.Fatal("read from closed device should fail")
	}

	// Try to write to closed device
	_, err = dev.Write([]byte{0x45, 0x00})
	if err == nil {
		t.Fatal("write to closed device should fail")
	}

	// Try to set MTU on closed device
	err = dev.SetMTU(1280)
	if err == nil {
		t.Fatal("SetMTU on closed device should fail")
	}

	// Try to get MTU on closed device
	_, err = dev.GetMTU()
	if err == nil {
		t.Fatal("GetMTU on closed device should fail")
	}
}

// TestMultipleDevices tests creating multiple devices simultaneously
func TestMultipleDevices(t *testing.T) {
	requireRoot(t)

	devices := make([]*Device, 3)

	// Create multiple devices
	for i := 0; i < 3; i++ {
		ip := net.IPv4(10, 0, byte(i+10), 1)
		netmask := net.IPv4Mask(255, 255, 255, 0)

		config := Config{
			MTU:     DefaultMTU,
			IP:      ip,
			Netmask: netmask,
		}

		dev, err := NewDevice(config)
		if err != nil {
			// Clean up any created devices
			for j := 0; j < i; j++ {
				devices[j].Close()
			}
			t.Fatalf("failed to create device %d: %v", i, err)
		}
		devices[i] = dev
		t.Logf("Created device %d: %s with IP %s", i, dev.Name(), ip)
	}

	// Verify all devices have unique names
	names := make(map[string]bool)
	for i, dev := range devices {
		if names[dev.Name()] {
			t.Fatalf("duplicate device name: %s", dev.Name())
		}
		names[dev.Name()] = true

		if dev.MTU() != DefaultMTU {
			t.Fatalf("device %d has wrong MTU: %d", i, dev.MTU())
		}
	}

	// Clean up all devices
	for i, dev := range devices {
		if err := dev.Close(); err != nil {
			t.Errorf("failed to close device %d: %v", i, err)
		}
	}
}
