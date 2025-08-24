# Real-time Packet Sniffer Makefile

BINARY_NAME=packet-sniffer
BUILD_DIR=build

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod

# Build the application
build:
	@echo "🔨 Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	$(GOBUILD) -o $(BUILD_DIR)/$(BINARY_NAME) -v ./...
	@echo "✅ Build complete: $(BUILD_DIR)/$(BINARY_NAME)"

# Install dependencies
deps:
	@echo "📦 Installing dependencies..."
	$(GOGET) github.com/google/gopacket
	$(GOMOD) tidy

# Run with demo parameters (requires sudo)
demo:
	@echo "🕵️  Running packet sniffer demo..."
	sudo $(GOCMD) run . -interface en0 -verbose -detect -count 50

# Monitor HTTP traffic
http-monitor:
	sudo $(GOCMD) run . -interface en0 -filter "tcp port 80" -protocols http -verbose

# Security monitoring mode
security-monitor:
	sudo $(GOCMD) run . -interface en0 -detect -verbose -format json -output security.json

# DNS monitoring
dns-monitor:
	sudo $(GOCMD) run . -interface en0 -filter "udp port 53" -protocols dns -verbose

# Show available interfaces
interfaces:
	sudo $(GOCMD) run .

# Clean build artifacts
clean:
	@echo "🧹 Cleaning..."
	$(GOCLEAN)
	rm -rf $(BUILD_DIR)
	rm -f *.json *.csv

# Format code
fmt:
	$(GOCMD) fmt ./...

# Test (when tests are added)
test:
	$(GOTEST) -v ./...

# Help
help:
	@echo "🕵️  Packet Sniffer - Available Commands:"
	@echo ""
	@echo "  build            - Build the application"
	@echo "  deps             - Install dependencies"
	@echo "  demo             - Run demo capture (50 packets)"
	@echo "  http-monitor     - Monitor HTTP traffic"
	@echo "  security-monitor - Security-focused monitoring"
	@echo "  dns-monitor      - Monitor DNS queries"
	@echo "  interfaces       - Show available network interfaces"
	@echo "  clean            - Clean build artifacts"
	@echo "  fmt              - Format code"
	@echo "  test             - Run tests"
	@echo ""
	@echo "Note: Most commands require sudo for packet capture"

.PHONY: build deps demo http-monitor security-monitor dns-monitor interfaces clean fmt test help
