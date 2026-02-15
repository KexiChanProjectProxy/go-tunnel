package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"go-tunnel/internal/config"
	"go-tunnel/internal/tunnel"
)

const (
	// Version information
	Version   = "v0.1.0"
	BuildDate = "unknown" // Can be set via -ldflags at build time
	GitCommit = "unknown" // Can be set via -ldflags at build time
)

var (
	configPath  = flag.String("config", "", "Path to TOML configuration file (required)")
	showVersion = flag.Bool("version", false, "Print version information and exit")
	showHelp    = flag.Bool("help", false, "Show usage information")
)

func main() {
	flag.Parse()

	// Handle -version flag
	if *showVersion {
		printVersion()
		os.Exit(0)
	}

	// Handle -help flag
	if *showHelp {
		printUsage()
		os.Exit(0)
	}

	// Validate required flags
	if *configPath == "" {
		fmt.Fprintf(os.Stderr, "Error: -config flag is required\n\n")
		printUsage()
		os.Exit(1)
	}

	// Load configuration
	log.Printf("Loading configuration from: %s", *configPath)
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Log startup information
	logStartupInfo(cfg)

	// Create and start tunnel based on mode
	var tunnel Tunnel
	switch cfg.Mode {
	case "server":
		tunnel, err = createServer(cfg)
		if err != nil {
			log.Fatalf("Failed to create server: %v", err)
		}
	case "client":
		tunnel, err = createClient(cfg)
		if err != nil {
			log.Fatalf("Failed to create client: %v", err)
		}
	default:
		log.Fatalf("Invalid mode: %s (must be 'server' or 'client')", cfg.Mode)
	}

	// Start the tunnel
	if err := tunnel.Start(); err != nil {
		log.Fatalf("Failed to start tunnel: %v", err)
	}

	// Set up signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Wait for shutdown signal
	sig := <-sigChan
	log.Printf("Received signal: %v", sig)
	log.Println("Shutting down gracefully...")

	// Stop the tunnel
	if err := tunnel.Stop(); err != nil {
		log.Printf("Error during shutdown: %v", err)
		os.Exit(1)
	}

	log.Println("Shutdown complete")
	os.Exit(0)
}

// Tunnel interface represents a server or client tunnel
type Tunnel interface {
	Start() error
	Stop() error
}

// createServer creates and initializes a tunnel server
func createServer(cfg *config.Config) (Tunnel, error) {
	log.Println("Creating tunnel server...")
	server, err := tunnel.NewServer(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create server: %w", err)
	}
	return server, nil
}

// createClient creates and initializes a tunnel client
func createClient(cfg *config.Config) (Tunnel, error) {
	log.Println("Creating tunnel client...")
	client, err := tunnel.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}
	return client, nil
}

// logStartupInfo logs important configuration details at startup
func logStartupInfo(cfg *config.Config) {
	log.Println("========================================")
	log.Printf("go-tunnel %s", Version)
	if GitCommit != "unknown" {
		log.Printf("Build: %s (%s)", GitCommit, BuildDate)
	}
	log.Println("========================================")
	log.Printf("Mode: %s", cfg.Mode)

	if cfg.Mode == "server" {
		log.Printf("Listen Address: %s", cfg.ListenAddr)
	} else {
		log.Printf("Server Address: %s", cfg.ServerAddr)
	}

	log.Printf("TUN Address: %s", cfg.TunAddr)
	log.Printf("TUN MTU: %d", cfg.TunMTU)
	log.Printf("Max Segment Payload: %d bytes", cfg.MaxSegmentPayload)

	if cfg.FECEnabled {
		log.Printf("FEC: Enabled (%d data + %d parity shards)",
			cfg.FECDataShards, cfg.FECParityShards)
	} else {
		log.Println("FEC: Disabled")
	}

	log.Printf("Keepalive Interval: %v", cfg.KeepaliveInterval)
	log.Printf("Rekey Interval: %v", cfg.RekeyInterval)
	log.Printf("Configured Peers: %d", len(cfg.Peers))

	// Log peer information
	for i, peer := range cfg.Peers {
		log.Printf("  Peer %d: %s (tunnel IP: %s, allowed IPs: %v)",
			i+1, peer.Name, peer.TunnelIP, peer.AllowedIPs)
	}
	log.Println("========================================")
}

// printVersion prints version information
func printVersion() {
	fmt.Printf("go-tunnel %s\n", Version)
	if GitCommit != "unknown" {
		fmt.Printf("Git Commit: %s\n", GitCommit)
		fmt.Printf("Build Date: %s\n", BuildDate)
	}
}

// printUsage prints usage information
func printUsage() {
	fmt.Fprintf(os.Stderr, `go-tunnel - Secure point-to-point VPN tunnel

Usage:
  go-tunnel -config <path> [options]

Options:
  -config <path>    Path to TOML configuration file (required)
  -version          Print version information and exit
  -help             Show this help message

Examples:
  # Run as server
  sudo ./go-tunnel -config server.toml

  # Run as client
  sudo ./go-tunnel -config client.toml

  # Show version
  ./go-tunnel -version

Configuration:
  See examples/server.toml and examples/client.toml for configuration examples.

Note:
  Root privileges (sudo) are typically required to create TUN interfaces.

`)
}
