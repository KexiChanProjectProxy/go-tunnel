package main

import (
	"fmt"
	"os"

	"go-tunnel/internal/config"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run verify_config.go <config.toml>")
		os.Exit(1)
	}

	cfg, err := config.LoadConfig(os.Args[1])
	if err != nil {
		fmt.Printf("Error loading config: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("✓ Configuration valid!\n")
	fmt.Printf("  Mode: %s\n", cfg.Mode)
	fmt.Printf("  TUN Address: %s\n", cfg.TunAddr)
	fmt.Printf("  MTU: %d\n", cfg.TunMTU)
	fmt.Printf("  FEC: %t (data=%d, parity=%d)\n", cfg.FECEnabled, cfg.FECDataShards, cfg.FECParityShards)
	fmt.Printf("  Peers: %d\n", len(cfg.Peers))
	for _, peer := range cfg.Peers {
		fmt.Printf("    - %s (%s)\n", peer.Name, peer.TunnelIP)
	}
}
