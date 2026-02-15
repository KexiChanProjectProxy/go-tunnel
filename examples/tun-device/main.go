// Example program demonstrating TUN device usage (requires root)
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"go-tunnel/internal/tun"
)

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("This example requires root privileges. Run with sudo.")
	}

	// Create TUN device configuration
	config := tun.Config{
		MTU:     1400,
		IP:      net.ParseIP("10.0.100.1"),
		Netmask: net.IPv4Mask(255, 255, 255, 0),
	}

	// Create the device
	dev, err := tun.NewDevice(config)
	if err != nil {
		log.Fatalf("Failed to create TUN device: %v", err)
	}
	defer dev.Close()

	fmt.Printf("Created TUN device: %s\n", dev.Name())
	fmt.Printf("IP: 10.0.100.1/24\n")
	fmt.Printf("MTU: %d\n", dev.MTU())
	fmt.Println("\nDevice is ready. Try: ping 10.0.100.2")
	fmt.Println("Press Ctrl+C to exit")

	// Handle signals for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Read packets in a goroutine
	go func() {
		buf := make([]byte, dev.MTU()+20)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				if !dev.IsClosed() {
					log.Printf("Read error: %v", err)
				}
				return
			}

			// Print packet info
			if n >= 20 {
				version := buf[0] >> 4
				if version == 4 {
					srcIP := net.IPv4(buf[12], buf[13], buf[14], buf[15])
					dstIP := net.IPv4(buf[16], buf[17], buf[18], buf[19])
					protocol := buf[9]
					fmt.Printf("Received IPv4 packet: %s -> %s, protocol=%d, len=%d\n",
						srcIP, dstIP, protocol, n)
				}
			}
		}
	}()

	// Wait for signal
	<-sigCh
	fmt.Println("\nShutting down...")
}
