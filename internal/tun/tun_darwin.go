//go:build darwin

package tun

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

// configure sets up the TUN device with IP address, netmask, and MTU on macOS
func (d *Device) configure() error {
	deviceName := d.iface.Name()

	// Set MTU
	if err := d.setMTUCmd(deviceName, d.config.MTU); err != nil {
		return fmt.Errorf("failed to set MTU: %w", err)
	}

	// Configure IP address if provided
	if d.config.IP != nil && d.config.Netmask != nil {
		if err := d.setIPCmd(deviceName, d.config.IP, d.config.Netmask); err != nil {
			return fmt.Errorf("failed to set IP address: %w", err)
		}
	}

	// Bring the interface up
	cmd := exec.Command("ifconfig", deviceName, "up")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to bring up interface: %w", err)
	}

	return nil
}

// setMTUCmd sets the MTU using ifconfig command
func (d *Device) setMTUCmd(deviceName string, mtu int) error {
	cmd := exec.Command("ifconfig", deviceName, "mtu", strconv.Itoa(mtu))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ifconfig mtu command failed: %w", err)
	}
	return nil
}

// setIPCmd sets the IP address and netmask using ifconfig command
func (d *Device) setIPCmd(deviceName string, ip net.IP, netmask net.IPMask) error {
	// For macOS, we need to specify both the local and destination addresses
	// For a point-to-point link, we use the same IP for both
	ipStr := ip.String()

	// Calculate network address for netmask
	maskSize, _ := netmask.Size()

	cmd := exec.Command("ifconfig", deviceName, ipStr, ipStr, "netmask", net.IP(netmask).String())
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig address command failed: %w (output: %s)", err, string(output))
	}

	// Add route for the network
	network := ip.Mask(netmask)
	cmd = exec.Command("route", "add", "-net", fmt.Sprintf("%s/%d", network.String(), maskSize), "-interface", deviceName)
	// Ignore errors from route command as the route might already exist
	cmd.Run()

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

	if err := d.setMTUCmd(d.iface.Name(), mtu); err != nil {
		return err
	}

	d.config.MTU = mtu
	return nil
}

// GetMTU retrieves the actual MTU from the device using ifconfig
func (d *Device) GetMTU() (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.closed {
		return 0, fmt.Errorf("device is closed")
	}

	cmd := exec.Command("ifconfig", d.iface.Name())
	output, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("ifconfig command failed: %w", err)
	}

	// Parse MTU from output
	// Example: "mtu 1500"
	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, "mtu") {
			fields := strings.Fields(line)
			for i, field := range fields {
				if field == "mtu" && i+1 < len(fields) {
					mtu, err := strconv.Atoi(fields[i+1])
					if err != nil {
						return 0, fmt.Errorf("failed to parse MTU: %w", err)
					}
					return mtu, nil
				}
			}
		}
	}

	return 0, fmt.Errorf("MTU not found in ifconfig output")
}
