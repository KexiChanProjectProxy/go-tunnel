.PHONY: all build test test-integration test-short bench clean install help

# Build variables
BINARY_NAME=go-tunnel
VERSION?=v0.1.0
GIT_COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS=-ldflags "\
	-X main.Version=$(VERSION) \
	-X main.GitCommit=$(GIT_COMMIT) \
	-X main.BuildDate=$(BUILD_DATE)"

# Directories
CMD_DIR=./cmd/go-tunnel
INSTALL_DIR=/usr/local/bin

# Default target
all: test build

## build: Build the binary
build:
	@echo "Building $(BINARY_NAME)..."
	@go build $(LDFLAGS) -o $(BINARY_NAME) $(CMD_DIR)
	@echo "Build complete: $(BINARY_NAME)"

## test: Run unit tests
test:
	@echo "Running unit tests..."
	@go test -v -race -cover ./...

## test-short: Run unit tests (skip slow tests)
test-short:
	@echo "Running unit tests (short mode)..."
	@go test -v -short -race ./...

## test-integration: Run integration tests (requires sudo for TUN device)
test-integration:
	@echo "Running integration tests..."
	@echo "Note: Some tests may require sudo for TUN device creation"
	@go test -v -tags=integration ./tests/ -timeout 30s

## bench: Run benchmarks
bench:
	@echo "Running benchmarks..."
	@go test -tags=integration -bench=. -benchmem ./tests/

## coverage: Generate test coverage report
coverage:
	@echo "Generating coverage report..."
	@go test -coverprofile=coverage.out ./...
	@go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

## fmt: Format code
fmt:
	@echo "Formatting code..."
	@go fmt ./...

## vet: Run go vet
vet:
	@echo "Running go vet..."
	@go vet ./...

## lint: Run golint (if available)
lint:
	@if command -v golint > /dev/null; then \
		echo "Running golint..."; \
		golint ./...; \
	else \
		echo "golint not found, skipping"; \
	fi

## staticcheck: Run staticcheck (if available)
staticcheck:
	@if command -v staticcheck > /dev/null; then \
		echo "Running staticcheck..."; \
		staticcheck ./...; \
	else \
		echo "staticcheck not found, skipping"; \
	fi

## check: Run all checks (fmt, vet, lint, staticcheck)
check: fmt vet lint staticcheck
	@echo "All checks complete"

## clean: Clean build artifacts
clean:
	@echo "Cleaning..."
	@rm -f $(BINARY_NAME)
	@rm -f coverage.out coverage.html
	@rm -f tests/*.test
	@rm -f cmd/go-tunnel/*.test
	@echo "Clean complete"

## install: Install binary to system (requires sudo)
install: build
	@echo "Installing $(BINARY_NAME) to $(INSTALL_DIR)..."
	@sudo install -m 755 $(BINARY_NAME) $(INSTALL_DIR)/$(BINARY_NAME)
	@echo "Installation complete"

## uninstall: Remove binary from system (requires sudo)
uninstall:
	@echo "Uninstalling $(BINARY_NAME) from $(INSTALL_DIR)..."
	@sudo rm -f $(INSTALL_DIR)/$(BINARY_NAME)
	@echo "Uninstall complete"

## deps: Download dependencies
deps:
	@echo "Downloading dependencies..."
	@go mod download
	@go mod tidy

## verify: Verify dependencies
verify:
	@echo "Verifying dependencies..."
	@go mod verify

## docker-build: Build Docker image (placeholder)
docker-build:
	@echo "Docker build not implemented yet"
	@echo "TODO: Create Dockerfile"

## help: Show this help message
help:
	@echo "Available targets:"
	@sed -n 's/^##//p' ${MAKEFILE_LIST} | column -t -s ':' | sed -e 's/^/ /'

# CI/CD targets

## ci: Run all CI checks
ci: check test
	@echo "CI checks complete"

## ci-integration: Run CI with integration tests (for CI/CD pipelines)
ci-integration: check test test-integration
	@echo "CI integration checks complete"
