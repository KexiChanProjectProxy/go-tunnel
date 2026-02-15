package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestFlagParsing(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		expectedOutput string
		expectedError  bool
	}{
		{
			name:           "version flag",
			args:           []string{"-version"},
			expectedOutput: "go-tunnel v0.1.0",
			expectedError:  false,
		},
		{
			name:           "help flag",
			args:           []string{"-help"},
			expectedOutput: "go-tunnel - Secure point-to-point VPN tunnel",
			expectedError:  false,
		},
		{
			name:           "missing config flag",
			args:           []string{},
			expectedOutput: "Error: -config flag is required",
			expectedError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build the binary for testing
			cmd := exec.Command("go", "build", "-o", "go-tunnel-test", ".")
			if err := cmd.Run(); err != nil {
				t.Fatalf("Failed to build binary: %v", err)
			}
			defer os.Remove("go-tunnel-test")

			// Run with test args
			cmd = exec.Command("./go-tunnel-test", tt.args...)
			output, err := cmd.CombinedOutput()

			if tt.expectedError && err == nil {
				t.Errorf("Expected error but got none")
			}

			if !strings.Contains(string(output), tt.expectedOutput) {
				t.Errorf("Expected output to contain %q, got: %s", tt.expectedOutput, string(output))
			}
		})
	}
}

func TestConfigValidation(t *testing.T) {
	// Create a temporary invalid config file
	invalidConfig := `
mode = "invalid"
tun_addr = "10.0.0.1/24"
`

	tmpfile, err := os.CreateTemp("", "invalid-*.toml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())

	if _, err := tmpfile.Write([]byte(invalidConfig)); err != nil {
		t.Fatal(err)
	}
	if err := tmpfile.Close(); err != nil {
		t.Fatal(err)
	}

	// Build the binary
	cmd := exec.Command("go", "build", "-o", "go-tunnel-test", ".")
	if err := cmd.Run(); err != nil {
		t.Fatalf("Failed to build binary: %v", err)
	}
	defer os.Remove("go-tunnel-test")

	// Run with invalid config
	cmd = exec.Command("./go-tunnel-test", "-config", tmpfile.Name())
	output, err := cmd.CombinedOutput()

	if err == nil {
		t.Error("Expected error for invalid config")
	}

	if !strings.Contains(string(output), "Failed to load configuration") {
		t.Errorf("Expected config validation error, got: %s", string(output))
	}
}

func TestConfigLoadingIntegration(t *testing.T) {
	tests := []struct {
		name         string
		config       string
		expectError  bool
		errorContains string
	}{
		{
			name: "valid server config",
			config: `
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"

[[peers]]
name = "test-client"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
`,
			expectError: false,
		},
		{
			name: "valid client config",
			config: `
mode = "client"
server_addr = "127.0.0.1:4820"
tun_addr = "10.0.0.2/24"

[[peers]]
name = "server"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.1"
allowed_ips = ["0.0.0.0/0"]
`,
			expectError: false,
		},
		{
			name: "invalid mode",
			config: `
mode = "router"
tun_addr = "10.0.0.1/24"

[[peers]]
name = "peer1"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
`,
			expectError: true,
			errorContains: "mode must be 'client' or 'server'",
		},
		{
			name: "missing required field - server listen_addr",
			config: `
mode = "server"
tun_addr = "10.0.0.1/24"

[[peers]]
name = "client1"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
`,
			expectError: true,
			errorContains: "server mode requires ListenAddr",
		},
		{
			name: "missing required field - client server_addr",
			config: `
mode = "client"
tun_addr = "10.0.0.2/24"

[[peers]]
name = "server"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.1"
allowed_ips = ["0.0.0.0/0"]
`,
			expectError: true,
			errorContains: "client mode requires ServerAddr",
		},
		{
			name: "invalid CIDR",
			config: `
mode = "server"
listen_addr = ":4820"
tun_addr = "not-a-cidr"

[[peers]]
name = "client1"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
`,
			expectError: true,
			errorContains: "invalid CIDR notation",
		},
		{
			name: "no peers",
			config: `
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"
`,
			expectError: true,
			errorContains: "at least one peer must be configured",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create temporary config file
			tmpfile, err := os.CreateTemp("", "config-*.toml")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(tmpfile.Name())

			if _, err := tmpfile.Write([]byte(tt.config)); err != nil {
				t.Fatal(err)
			}
			if err := tmpfile.Close(); err != nil {
				t.Fatal(err)
			}

			// Build the binary
			cmd := exec.Command("go", "build", "-o", "go-tunnel-test", ".")
			if err := cmd.Run(); err != nil {
				t.Fatalf("Failed to build binary: %v", err)
			}
			defer os.Remove("go-tunnel-test")

			// Run with test config
			cmd = exec.Command("./go-tunnel-test", "-config", tmpfile.Name())
			output, err := cmd.CombinedOutput()

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error but got none. Output: %s", string(output))
				}
				if tt.errorContains != "" && !strings.Contains(string(output), tt.errorContains) {
					t.Errorf("Expected error to contain %q, got: %s", tt.errorContains, string(output))
				}
			} else {
				// For valid configs, we expect TUN device creation to fail (no root)
				// but config loading should succeed
				outputStr := string(output)
				if !strings.Contains(outputStr, "Loading configuration from:") {
					t.Errorf("Expected config to load successfully. Output: %s", outputStr)
				}
			}
		})
	}
}

func TestVersionInfo(t *testing.T) {
	// Save original stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	// Reset flags for testing
	*showVersion = false
	os.Args = []string{"go-tunnel", "-version"}

	// This won't actually run main, so we test the printVersion function directly
	printVersion()

	// Restore stdout
	w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "go-tunnel v0.1.0") {
		t.Errorf("Expected version output, got: %s", output)
	}
}

func TestUsageInfo(t *testing.T) {
	// Save original stderr
	oldStderr := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w

	// Test printUsage function
	printUsage()

	// Restore stderr
	w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	buf.ReadFrom(r)
	output := buf.String()

	expectedStrings := []string{
		"go-tunnel - Secure point-to-point VPN tunnel",
		"Usage:",
		"-config",
		"-version",
		"-help",
		"Examples:",
	}

	for _, expected := range expectedStrings {
		if !strings.Contains(output, expected) {
			t.Errorf("Expected usage to contain %q, got: %s", expected, output)
		}
	}
}

func TestStartupLogging(t *testing.T) {
	// This test verifies that the startup info logging works correctly
	// We can't easily test the full flow, but we can verify the config
	// is properly formatted in the logs

	// Create a valid test config
	validConfig := `
mode = "server"
listen_addr = ":4820"
tun_addr = "10.0.0.1/24"
tun_mtu = 1500
max_segment_payload = 1300
fec_enabled = true
fec_data_shards = 4
fec_parity_shards = 2

[[peers]]
name = "test-peer"
psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tunnel_ip = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
keepalive = 25
`

	tmpfile, err := os.CreateTemp("", "startup-*.toml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())

	if _, err := tmpfile.Write([]byte(validConfig)); err != nil {
		t.Fatal(err)
	}
	if err := tmpfile.Close(); err != nil {
		t.Fatal(err)
	}

	// Build the binary
	cmd := exec.Command("go", "build", "-o", "go-tunnel-test", ".")
	if err := cmd.Run(); err != nil {
		t.Fatalf("Failed to build binary: %v", err)
	}
	defer os.Remove("go-tunnel-test")

	// Run and capture output
	cmd = exec.Command("./go-tunnel-test", "-config", tmpfile.Name())
	output, _ := cmd.CombinedOutput()
	outputStr := string(output)

	// Verify startup logging includes key information
	expectedLogs := []string{
		"Loading configuration from:",
		"go-tunnel v0.1.0",
		"Mode: server",
		"Listen Address: :4820",
		"TUN Address: 10.0.0.1/24",
		"TUN MTU: 1500",
		"Max Segment Payload: 1300",
		"FEC: Enabled (4 data + 2 parity shards)",
		"Configured Peers: 1",
		"test-peer",
	}

	for _, expected := range expectedLogs {
		if !strings.Contains(outputStr, expected) {
			t.Errorf("Expected startup log to contain %q, got: %s", expected, outputStr)
		}
	}
}
