package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
	"strings"
)

func main() {

	// Command line flags
	var (
		iface       = flag.String("interface", "", "Network interface to capture (e.g., eth0, wlan0)")
		filter      = flag.String("filter", "", "BPF filter (e.g., 'tcp port 80', 'host google.com')")
		output      = flag.String("output", "", "Output file for results")
		format      = flag.String("format", "console", "Output format: console, json, csv, pcap")
		count       = flag.Int("count", 0, "Number of packets to capture (0 = unlimited)")
		verbose     = flag.Bool("verbose", false, "Verbose packet details")
		showStats   = flag.Bool("stats", true, "Show traffic statistics")
		detect      = flag.Bool("detect", true, "Enable suspicious activity detection")
		protocols   = flag.String("protocols", "all", "Protocols to analyze: all, tcp, udp, icmp, http, dns")
		duration    = flag.Duration("duration", 0, "Capture duration (0 = unlimited)")
		promiscuous = flag.Bool("promiscuous", false, "Enable promiscuous mode")
	)

	flag.Parse()

	// Show available interfaces if none specified
	if *iface == "" {
		fmt.Println("Available network interfaces:")
		interfaces, err := getNetworkInterfaces()
		if err != nil {
			log.Fatal("Error getting interfaces:", err)
		}

		for _, i := range interfaces {
			fmt.Printf("  %s - %s\n", i.Name, i.Description)
		}
		fmt.Println("\nUsage: go run . -interface <interface_name> [options]")
		fmt.Println("\nExamples:")
		fmt.Println("  go run . -interface eth0 -filter 'tcp port 80'")
		fmt.Println("  go run . -interface wlan0 -verbose -detect")
		fmt.Println("  sudo go run . -interface en0 -format json -output capture.json")
		flag.PrintDefaults()
		os.Exit(1)
	}

	// Create sniffer configuration
	config := &SnifferConfig{
		Interface:   *iface,
		Filter:      *filter,
		OutputFile:  *output,
		Format:      *format,
		PacketCount: *count,
		Verbose:     *verbose,
		ShowStats:   *showStats,
		Detection:   *detect,
		Protocols:   *protocols,
		Duration:    *duration,
		Promiscuous: *promiscuous,
	}

	// Initialize packet sniffer
	sniffer, err := NewPacketSniffer(config)
	if err != nil {
		log.Fatal("Error creating sniffer:", err)
	}

	// Initialize traffic analyzer
	analyzer := NewTrafficAnalyzer(config)

	// Initialize suspicious activity detector
	detector := NewSuspiciousActivityDetector(config)

	// Initialize output formatter
	outputter := NewOutputFormatter(config)

	fmt.Printf("🕵️  Starting packet capture on interface: %s\n", *iface)
	if *filter != "" {
		fmt.Printf("🔍 BPF Filter: %s\n", *filter)
	}
	fmt.Printf("📊 Protocols: %s\n", *protocols)
	fmt.Printf("🛡️  Detection: %v\n", *detect)
	if *count > 0 {
		fmt.Printf("📦 Packet limit: %d\n", *count)
	}
	if *duration > 0 {
		fmt.Printf("⏱️  Duration: %v\n", *duration)
	}
	fmt.Println()

	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// Start capture
	packetChan := make(chan *PacketInfo, 1000)

	go func() {
		err := sniffer.StartCapture(packetChan)
		if err != nil {
			log.Printf("Capture error: %v", err)
		}
	}()

	// Process packets
	start := time.Now()
	packetCount := 0

	for {
		select {
		case packet := <-packetChan:
			packetCount++

			// Analyze packet
			analyzer.ProcessPacket(packet)

			// Detect suspicious activity
			if *detect {
				alerts := detector.AnalyzePacket(packet)
				for _, alert := range alerts {
					fmt.Printf("🚨 ALERT: %s\n", alert.Description)
					if *verbose {
						fmt.Printf("   Source: %s:%d -> Dest: %s:%d\n",
							packet.SrcIP, packet.SrcPort, packet.DstIP, packet.DstPort)
						fmt.Printf("   Severity: %s, Type: %s\n", alert.Severity, alert.Type)
					}
				}
			}

			// Show packet details if verbose
			if *verbose {
				fmt.Printf("📦 [%d] %s %s:%d -> %s:%d (%d bytes)\n",
					packetCount, packet.Protocol, packet.SrcIP, packet.SrcPort,
					packet.DstIP, packet.DstPort, packet.Length)

				if packet.Protocol == "HTTP" && packet.HTTPInfo != nil {
					fmt.Printf("   HTTP: %s %s\n", packet.HTTPInfo.Method, packet.HTTPInfo.URL)
				}
				if packet.Protocol == "DNS" && packet.DNSInfo != nil {
					fmt.Printf("   DNS: %s -> %s\n", packet.DNSInfo.Query, packet.DNSInfo.Response)
				}
			}

			// Check limits
			if *count > 0 && packetCount >= *count {
				fmt.Printf("\n✅ Reached packet limit (%d packets)\n", *count)
				goto finish
			}

		case <-sigChan:
			fmt.Printf("\n🛑 Interrupt received, stopping capture...\n")
			goto finish

		default:
			// Check duration limit
			if *duration > 0 && time.Since(start) >= *duration {
				fmt.Printf("\n⏰ Duration limit reached (%v)\n", *duration)
				goto finish
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

finish:
	// Stop capture
	sniffer.Stop()
	finishDuration := time.Since(start)

	// Generate final statistics and output
	finishStats := analyzer.GetStatistics()
	alerts := detector.GetAllAlerts()

	err = outputter.GenerateReport(finishStats, alerts, packetCount, finishDuration)
	if err != nil {
		log.Printf("Error generating report: %v", err)
	}

	// Show final summary
	fmt.Printf("\n" + strings.Repeat("=", 80) + "\n")
	fmt.Printf("              📊 PACKET CAPTURE SUMMARY\n")
	fmt.Printf(strings.Repeat("=", 80) + "\n")
	fmt.Printf("⏱️  Capture Duration: %v\n", finishDuration)
	fmt.Printf("📦 Total Packets: %d\n", packetCount)
	fmt.Printf("📈 Packets/sec: %.1f\n", float64(packetCount)/finishDuration.Seconds())
	if finishStats != nil {
		fmt.Printf("🔍 Protocols Detected: %d\n", len(finishStats.ProtocolCounts))
	} else {
		fmt.Printf("🔍 Protocols Detected: N/A\n")
	}
	if *detect {
		fmt.Printf("🚨 Security Alerts: %d\n", len(alerts))
	}

	if *output != "" {
		fmt.Printf("💾 Results saved to: %s\n", *output)
	}

	fmt.Printf("\n🎯 Ready for BreachForce demonstration!\n")
}
