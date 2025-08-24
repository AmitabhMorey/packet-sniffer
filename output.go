package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type OutputFormatter struct {
	config *SnifferConfig
}

type CaptureReport struct {
	Timestamp      time.Time            `json:"timestamp"`
	Duration       string               `json:"duration"`
	PacketCount    int                  `json:"packet_count"`
	Statistics     *TrafficStatistics   `json:"statistics"`
	SecurityAlerts []SecurityAlert      `json:"security_alerts"`
}

// NewOutputFormatter creates a new output formatter
func NewOutputFormatter(config *SnifferConfig) *OutputFormatter {
	return &OutputFormatter{
		config: config,
	}
}

// GenerateReport creates a comprehensive capture report
func (of *OutputFormatter) GenerateReport(stats *TrafficStatistics, alerts []SecurityAlert, packetCount int, duration time.Duration) error {
	report := CaptureReport{
		Timestamp:      time.Now(),
		Duration:       duration.String(),
		PacketCount:    packetCount,
		Statistics:     stats,
		SecurityAlerts: alerts,
	}
	
	switch of.config.Format {
	case "json":
		return of.outputJSON(report)
	case "csv":
		return of.outputCSV(report)
	case "console":
		return of.outputConsole(report)
	default:
		return of.outputConsole(report)
	}
}

// outputJSON generates JSON format output
func (of *OutputFormatter) outputJSON(report CaptureReport) error {
	jsonData, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	
	if of.config.OutputFile != "" {
		return os.WriteFile(of.config.OutputFile, jsonData, 0644)
	}
	
	fmt.Println("\n" + strings.Repeat("=", 80))
	fmt.Println("              📄 JSON CAPTURE REPORT")
	fmt.Println(strings.Repeat("=", 80))
	fmt.Println(string(jsonData))
	
	return nil
}

// outputCSV generates CSV format output
func (of *OutputFormatter) outputCSV(report CaptureReport) error {
	var file *os.File
	var err error
	
	if of.config.OutputFile != "" {
		file, err = os.Create(of.config.OutputFile)
		if err != nil {
			return err
		}
		defer file.Close()
	} else {
		file = os.Stdout
	}
	
	writer := csv.NewWriter(file)
	defer writer.Flush()
	
	// Write statistics CSV
	fmt.Fprintf(file, "# Packet Capture Statistics\n")
	fmt.Fprintf(file, "# Duration: %s\n", report.Duration)
	fmt.Fprintf(file, "# Total Packets: %d\n", report.PacketCount)
	fmt.Fprintf(file, "# Security Alerts: %d\n\n", len(report.SecurityAlerts))
	
	// Protocol statistics
	writer.Write([]string{"Protocol", "Packet Count"})
	for protocol, count := range report.Statistics.ProtocolCounts {
		writer.Write([]string{protocol, fmt.Sprintf("%d", count)})
	}
	
	writer.Write([]string{""}) // Empty line
	
	// Top hosts
	writer.Write([]string{"Host", "Packet Count"})
	for _, host := range report.Statistics.TopHosts {
		writer.Write([]string{host.Host, fmt.Sprintf("%d", host.PacketCount)})
	}
	
	writer.Write([]string{""}) // Empty line
	
	// Security alerts
	writer.Write([]string{"Timestamp", "Alert Type", "Severity", "Source IP", "Description"})
	for _, alert := range report.SecurityAlerts {
		writer.Write([]string{
			alert.Timestamp.Format(time.RFC3339),
			alert.Type,
			alert.Severity,
			alert.SrcIP,
			alert.Description,
		})
	}
	
	return nil
}

// outputConsole generates formatted console output
func (of *OutputFormatter) outputConsole(report CaptureReport) error {
	var output string
	
	if of.config.OutputFile != "" {
		file, err := os.Create(of.config.OutputFile)
		if err != nil {
			return err
		}
		defer file.Close()
		
		consoleOutput := of.generateConsoleOutput(report)
		_, err = file.WriteString(consoleOutput)
		return err
	}
	
	output = of.generateConsoleOutput(report)
	fmt.Print(output)
	return nil
}

// generateConsoleOutput creates formatted console output
func (of *OutputFormatter) generateConsoleOutput(report CaptureReport) string {
	var output string
	
	// Header
	output += "\n" + strings.Repeat("=", 80) + "\n"
	output += "                🕵️  PACKET CAPTURE ANALYSIS REPORT\n"
	output += strings.Repeat("=", 80) + "\n\n"
	
	// Basic statistics
	output += "📊 CAPTURE SUMMARY\n"
	output += strings.Repeat("-", 50) + "\n"
	output += fmt.Sprintf("⏱️  Duration: %s\n", report.Duration)
	output += fmt.Sprintf("📦 Total Packets: %d\n", report.PacketCount)
	output += fmt.Sprintf("💾 Total Bytes: %s\n", formatBytes(report.Statistics.TotalBytes))
	output += fmt.Sprintf("📈 Avg Packets/sec: %.1f\n", 
		float64(report.PacketCount)/report.Statistics.EndTime.Sub(report.Statistics.StartTime).Seconds())
	output += "\n"
	
	// Protocol distribution
	if len(report.Statistics.ProtocolCounts) > 0 {
		output += "🔍 PROTOCOL DISTRIBUTION\n"
		output += strings.Repeat("-", 50) + "\n"
		for protocol, count := range report.Statistics.ProtocolCounts {
			percentage := float64(count) / float64(report.PacketCount) * 100
			output += fmt.Sprintf("   %-10s: %6d packets (%.1f%%)\n", protocol, count, percentage)
		}
		output += "\n"
	}
	
	// Top hosts
	if len(report.Statistics.TopHosts) > 0 {
		output += "🎯 TOP ACTIVE HOSTS\n"
		output += strings.Repeat("-", 50) + "\n"
		for i, host := range report.Statistics.TopHosts {
			if i >= 10 { break }
			percentage := float64(host.PacketCount) / float64(report.PacketCount) * 100
			output += fmt.Sprintf("   %-15s: %6d packets (%.1f%%)\n", 
				host.Host, host.PacketCount, percentage)
		}
		output += "\n"
	}
	
	// Top ports
	if len(report.Statistics.TopPorts) > 0 {
		output += "🔌 TOP ACTIVE PORTS\n"
		output += strings.Repeat("-", 50) + "\n"
		for i, port := range report.Statistics.TopPorts {
			if i >= 10 { break }
			output += fmt.Sprintf("   %-6d %-12s: %6d packets\n", 
				port.Port, fmt.Sprintf("(%s)", port.Service), port.PacketCount)
		}
		output += "\n"
	}
	
	// HTTP requests
	if len(report.Statistics.HTTPRequests) > 0 {
		output += "🌐 HTTP ACTIVITY\n"
		output += strings.Repeat("-", 50) + "\n"
		for i, req := range report.Statistics.HTTPRequests {
			if i >= 5 { break } // Show first 5 requests
			output += fmt.Sprintf("   %s %s\n", req.Method, req.URL)
			output += fmt.Sprintf("      From: %s at %s\n", 
				req.SrcIP, req.Timestamp.Format("15:04:05"))
		}
		if len(report.Statistics.HTTPRequests) > 5 {
			output += fmt.Sprintf("   ... and %d more HTTP requests\n", 
				len(report.Statistics.HTTPRequests)-5)
		}
		output += "\n"
	}
	
	// DNS queries
	if len(report.Statistics.DNSQueries) > 0 {
		output += "🔍 DNS ACTIVITY\n"
		output += strings.Repeat("-", 50) + "\n"
		for i, dns := range report.Statistics.DNSQueries {
			if i >= 5 { break } // Show first 5 queries
			output += fmt.Sprintf("   %s (%s)\n", dns.Query, dns.QueryType)
			output += fmt.Sprintf("      From: %s at %s\n", 
				dns.SrcIP, dns.Timestamp.Format("15:04:05"))
		}
		if len(report.Statistics.DNSQueries) > 5 {
			output += fmt.Sprintf("   ... and %d more DNS queries\n", 
				len(report.Statistics.DNSQueries)-5)
		}
		output += "\n"
	}
	
	// Security alerts
	if len(report.SecurityAlerts) > 0 {
		output += "🚨 SECURITY ALERTS\n"
		output += strings.Repeat("-", 50) + "\n"
		
		alertCounts := make(map[string]int)
		for _, alert := range report.SecurityAlerts {
			alertCounts[alert.Type]++
		}
		
		// Summary
		for alertType, count := range alertCounts {
			output += fmt.Sprintf("   %-20s: %d alerts\n", alertType, count)
		}
		output += "\n"
		
		// Recent alerts
		output += "📋 RECENT ALERTS:\n"
		recentAlerts := len(report.SecurityAlerts)
		if recentAlerts > 5 {
			recentAlerts = 5
		}
		
		for i := 0; i < recentAlerts; i++ {
			alert := report.SecurityAlerts[len(report.SecurityAlerts)-recentAlerts+i]
			output += fmt.Sprintf("   [%s] %s - %s\n", 
				alert.Severity, alert.Type, alert.Description)
			output += fmt.Sprintf("      %s -> %s at %s\n", 
				alert.SrcIP, alert.DstIP, alert.Timestamp.Format("15:04:05"))
		}
		output += "\n"
	} else {
		output += "✅ No security alerts detected\n\n"
	}
	
	// Footer
	output += strings.Repeat("=", 80) + "\n"
	output += "🎯 Analysis complete! Perfect for BreachForce demonstration.\n"
	
	return output
}

// formatBytes converts bytes to human readable format
func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}
