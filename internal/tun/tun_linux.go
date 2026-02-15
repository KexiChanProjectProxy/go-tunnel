//go:build linux

package tun

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

// configure sets up the TUN device with IP address, netmask, and MTU
func (d *Device) configure() error {
	deviceName := d.iface.Name()

	// Get the link
	link, err := netlink.LinkByName(deviceName)
	if err != nil {
		return fmt.Errorf("failed to get link %s: %w", deviceName, err)
	}

	// Set MTU
	if err := netlink.LinkSetMTU(link, d.config.MTU); err != nil {
		return fmt.Errorf("failed to set MTU: %w", err)
	}

	// Configure IP address if provided
	if d.config.IP != nil && d.config.Netmask != nil {
		maskSize, _ := d.config.Netmask.Size()
		addr := &netlink.Addr{
			IPNet: &net.IPNet{
				IP:   d.config.IP,
				Mask: d.config.Netmask,
			},
		}

		if err := netlink.AddrAdd(link, addr); err != nil {
			return fmt.Errorf("failed to add IP address %s/%d: %w", d.config.IP, maskSize, err)
		}
	}

	// Bring the interface up
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("failed to bring up interface: %w", err)
	}

	return nil
}

// SetMTU updates the MTU of the device
func (d *Device) SetMTU(mtu int) error {
	if mtu < MinMTU || mtu > MaxMTU {
		return fmt.Errorf("invalid MTU %d: must be between %d and %d", mtu, MinMTU, MaxMTU)
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return fmt.Errorf("device is closed")
	}

	link, err := netlink.LinkByName(d.iface.Name())
	if err != nil {
		return fmt.Errorf("failed to get link: %w", err)
	}

	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		return fmt.Errorf("failed to set MTU: %w", err)
	}

	d.config.MTU = mtu
	return nil
}

// GetMTU retrieves the actual MTU from the device
func (d *Device) GetMTU() (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.closed {
		return 0, fmt.Errorf("device is closed")
	}

	link, err := netlink.LinkByName(d.iface.Name())
	if err != nil {
		return 0, fmt.Errorf("failed to get link: %w", err)
	}

	return link.Attrs().MTU, nil
}
