#!/bin/bash

# Real-time Packet Sniffer Examples Script (macOS Compatible)
echo "🕵️  Real-time Packet Sniffer - Example Usage Demonstrations"
echo "============================================================="
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "⚠️  Warning: Most packet capture operations require root privileges"
    echo "    Please run: sudo $0"
    echo ""
fi

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo "❌ Go is not installed. Please install Go 1.21+ first."
    exit 1
fi

echo "✅ Go found: $(go version)"
echo ""

# Test basic functionality
echo "🧪 Testing Core Functionality"
echo "=============================="
echo ""

echo "📋 Showing Available Network Interfaces:"
go run . 2>/dev/null || echo "Run with sudo to see interfaces"
echo ""

read -p "Press Enter to test packet capture..."

echo ""
echo "🕵️  Testing Basic Packet Capture (5 packets on en0):"
echo "sudo go run . -interface en0 -count 5 -verbose"
echo ""

if [ "$EUID" -eq 0 ]; then
    go run . -interface en0 -count 5 -verbose
    echo "✅ Basic packet capture test completed!"
else
    echo "⚠️  Skipping (requires root privileges)"
fi

echo ""
read -p "Press Enter for JSON output test..."

echo ""
echo "📊 Testing JSON Output:"
if [ "$EUID" -eq 0 ]; then
    go run . -interface en0 -count 3 -format json -output demo.json
    if [ -f "demo.json" ]; then
        echo "✅ JSON output created successfully!"
        echo "File size: $(wc -c < demo.json) bytes"
    fi
else
    echo "⚠️  Skipping (requires root privileges)"
fi

echo ""
echo "🎯 BreachForce Demo Commands:"
echo "sudo go run . -interface en0 -detect -verbose -count 10"
echo "sudo go run . -interface en0 -filter 'tcp port 80' -format json"
echo ""

echo "🎉 Ready for BreachForce Meetup 8!"
