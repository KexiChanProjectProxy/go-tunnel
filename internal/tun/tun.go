// Package tun provides a cross-platform TUN device wrapper
package tun

import (
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/songgao/water"
)

const (
	// DefaultMTU is the default MTU for TUN devices
	DefaultMTU = 1500
	// MaxMTU is the maximum allowed MTU
	MaxMTU = 65535
	// MinMTU is the minimum allowed MTU
	MinMTU = 68 // Minimum IPv4 MTU
)

// Config contains TUN device configuration
type Config struct {
	// DeviceName is the name of the TUN device (optional, auto-generated if empty)
	DeviceName string
	// MTU is the maximum transmission unit (default: 1500)
	MTU int
	// IP is the IP address to assign to the device
	IP net.IP
	// Netmask is the network mask
	Netmask net.IPMask
}

// Device represents a TUN network device
type Device struct {
	iface  *water.Interface
	config Config
	mu     sync.RWMutex
	closed bool
}

// NewDevice creates and configures a new TUN device
func NewDevice(config Config) (*Device, error) {
	// Validate and set defaults
	if config.MTU == 0 {
		config.MTU = DefaultMTU
	}
	if config.MTU < MinMTU || config.MTU > MaxMTU {
		return nil, fmt.Errorf("invalid MTU %d: must be between %d and %d", config.MTU, MinMTU, MaxMTU)
	}

	// Create TUN interface
	waterConfig := water.Config{
		DeviceType: water.TUN,
	}
	if config.DeviceName != "" {
		waterConfig.Name = config.DeviceName
	}

	iface, err := water.New(waterConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create TUN device: %w", err)
	}

	dev := &Device{
		iface:  iface,
		config: config,
	}

	// Configure the device
	if err := dev.configure(); err != nil {
		iface.Close()
		return nil, fmt.Errorf("failed to configure TUN device: %w", err)
	}

	return dev, nil
}

// Read reads an IP packet from the TUN device
func (d *Device) Read(buf []byte) (int, error) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return 0, io.EOF
	}
	iface := d.iface
	d.mu.RUnlock()

	n, err := iface.Read(buf)
	if err != nil {
		d.mu.RLock()
		closed := d.closed
		d.mu.RUnlock()
		if closed {
			return 0, io.EOF
		}
		return n, fmt.Errorf("TUN read error: %w", err)
	}
	return n, nil
}

// Write writes an IP packet to the TUN device
func (d *Device) Write(buf []byte) (int, error) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return 0, io.EOF
	}
	iface := d.iface
	d.mu.RUnlock()

	n, err := iface.Write(buf)
	if err != nil {
		d.mu.RLock()
		closed := d.closed
		d.mu.RUnlock()
		if closed {
			return 0, io.EOF
		}
		return n, fmt.Errorf("TUN write error: %w", err)
	}
	return n, nil
}

// Name returns the device name
func (d *Device) Name() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.iface == nil {
		return ""
	}
	return d.iface.Name()
}

// MTU returns the configured MTU
func (d *Device) MTU() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.config.MTU
}

// Close closes the TUN device gracefully
func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return nil
	}

	d.closed = true

	if d.iface != nil {
		if err := d.iface.Close(); err != nil {
			return fmt.Errorf("failed to close TUN device: %w", err)
		}
	}

	return nil
}

// IsClosed returns whether the device is closed
func (d *Device) IsClosed() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.closed
}
