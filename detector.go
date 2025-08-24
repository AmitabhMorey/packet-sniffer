package main

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

type SuspiciousActivityDetector struct {
	config *SnifferConfig
	alerts []SecurityAlert
	mutex  sync.RWMutex
	
	// Detection state
	portScanTracker    map[string]*PortScanInfo
	dnsTracker         map[string]*DNSInfo
	connectionTracker  map[string]*ConnectionInfo
	bruteForceTracker  map[string]*BruteForceInfo
}

type SecurityAlert struct {
	Timestamp   time.Time `json:"timestamp"`
	Type        string    `json:"type"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	SrcIP       string    `json:"src_ip"`
	DstIP       string    `json:"dst_ip"`
	Details     string    `json:"details"`
}

type PortScanInfo struct {
	SourceIP      string
	TargetPorts   map[uint16]bool
	FirstSeen     time.Time
	LastSeen      time.Time
	PacketCount   int
}

type ConnectionInfo struct {
	SourceIP      string
	DestIP        string
	ConnectionCount int
	FirstSeen     time.Time
	LastSeen      time.Time
}

type BruteForceInfo struct {
	SourceIP      string
	TargetIP      string
	TargetPort    uint16
	AttemptCount  int
	FirstSeen     time.Time
	LastSeen      time.Time
}

// NewSuspiciousActivityDetector creates a new detector
func NewSuspiciousActivityDetector(config *SnifferConfig) *SuspiciousActivityDetector {
	return &SuspiciousActivityDetector{
		config:             config,
		alerts:            make([]SecurityAlert, 0),
		portScanTracker:   make(map[string]*PortScanInfo),
		dnsTracker:        make(map[string]*DNSInfo),
		connectionTracker: make(map[string]*ConnectionInfo),
		bruteForceTracker: make(map[string]*BruteForceInfo),
	}
}

// AnalyzePacket analyzes a packet for suspicious activity
func (sad *SuspiciousActivityDetector) AnalyzePacket(packet *PacketInfo) []SecurityAlert {
	if !sad.config.Detection {
		return nil
	}
	
	sad.mutex.Lock()
	defer sad.mutex.Unlock()
	
	var alerts []SecurityAlert
	
	// Check for port scanning
	if scanAlert := sad.detectPortScan(packet); scanAlert != nil {
		alerts = append(alerts, *scanAlert)
	}
	
	// Check for suspicious DNS activity
	if dnsAlert := sad.detectSuspiciousDNS(packet); dnsAlert != nil {
		alerts = append(alerts, *dnsAlert)
	}
	
	// Check for connection flooding
	if floodAlert := sad.detectConnectionFlooding(packet); floodAlert != nil {
		alerts = append(alerts, *floodAlert)
	}
	
	// Check for brute force attempts
	if bruteAlert := sad.detectBruteForce(packet); bruteAlert != nil {
		alerts = append(alerts, *bruteAlert)
	}
	
	// Check for suspicious payloads
	if payloadAlert := sad.detectSuspiciousPayload(packet); payloadAlert != nil {
		alerts = append(alerts, *payloadAlert)
	}
	
	// Store alerts
	for _, alert := range alerts {
		sad.alerts = append(sad.alerts, alert)
	}
	
	return alerts
}

// detectPortScan detects port scanning activity
func (sad *SuspiciousActivityDetector) detectPortScan(packet *PacketInfo) *SecurityAlert {
	if packet.Protocol != "TCP" || packet.SrcIP == "" || packet.DstIP == "" {
		return nil
	}
	
	key := fmt.Sprintf("%s->%s", packet.SrcIP, packet.DstIP)
	
	if info, exists := sad.portScanTracker[key]; exists {
		info.TargetPorts[packet.DstPort] = true
		info.LastSeen = packet.Timestamp
		info.PacketCount++
		
		// Alert if scanning multiple ports quickly
		if len(info.TargetPorts) > 10 && packet.Timestamp.Sub(info.FirstSeen) < time.Minute*5 {
			return &SecurityAlert{
				Timestamp:   packet.Timestamp,
				Type:        "Port Scan",
				Severity:    "Medium",
				Description: fmt.Sprintf("Port scan detected from %s targeting %s (%d ports in %v)", 
					packet.SrcIP, packet.DstIP, len(info.TargetPorts), packet.Timestamp.Sub(info.FirstSeen)),
				SrcIP:       packet.SrcIP,
				DstIP:       packet.DstIP,
				Details:     fmt.Sprintf("Scanned ports: %d, Packets: %d", len(info.TargetPorts), info.PacketCount),
			}
		}
	} else {
		sad.portScanTracker[key] = &PortScanInfo{
			SourceIP:    packet.SrcIP,
			TargetPorts: map[uint16]bool{packet.DstPort: true},
			FirstSeen:   packet.Timestamp,
			LastSeen:    packet.Timestamp,
			PacketCount: 1,
		}
	}
	
	return nil
}

// detectSuspiciousDNS detects suspicious DNS activity
func (sad *SuspiciousActivityDetector) detectSuspiciousDNS(packet *PacketInfo) *SecurityAlert {
	if packet.Protocol != "DNS" || packet.DNSInfo == nil {
		return nil
	}
	
	query := strings.ToLower(packet.DNSInfo.Query)
	
	// Check for suspicious domains
	suspiciousDomains := []string{
		"malware", "botnet", "phishing", "spam", "exploit",
		"ddns", "dynamic", "no-ip", "duckdns",
	}
	
	for _, suspicious := range suspiciousDomains {
		if strings.Contains(query, suspicious) {
			return &SecurityAlert{
				Timestamp:   packet.Timestamp,
				Type:        "Suspicious DNS",
				Severity:    "Medium",
				Description: fmt.Sprintf("Suspicious DNS query detected: %s", query),
				SrcIP:       packet.SrcIP,
				Details:     fmt.Sprintf("Query: %s, Type: %s", query, packet.DNSInfo.QueryType),
			}
		}
	}
	
	// Check for excessive DNS queries
	// Implementation would track DNS query frequency per source IP
	
	return nil
}

// detectConnectionFlooding detects connection flooding attacks
func (sad *SuspiciousActivityDetector) detectConnectionFlooding(packet *PacketInfo) *SecurityAlert {
	if packet.TCPInfo == nil {
		return nil
	}
	
	// Check for SYN flood (multiple SYN packets)
	for _, flag := range packet.TCPInfo.Flags {
		if flag == "SYN" {
			key := fmt.Sprintf("%s->%s:%d", packet.SrcIP, packet.DstIP, packet.DstPort)
			
			if info, exists := sad.connectionTracker[key]; exists {
				info.ConnectionCount++
				info.LastSeen = packet.Timestamp
				
				// Alert if too many connections in short time
				if info.ConnectionCount > 50 && packet.Timestamp.Sub(info.FirstSeen) < time.Minute*2 {
					return &SecurityAlert{
						Timestamp:   packet.Timestamp,
						Type:        "SYN Flood",
						Severity:    "High",
						Description: fmt.Sprintf("SYN flood attack detected from %s to %s:%d", 
							packet.SrcIP, packet.DstIP, packet.DstPort),
						SrcIP:       packet.SrcIP,
						DstIP:       packet.DstIP,
						Details:     fmt.Sprintf("Connections: %d in %v", info.ConnectionCount, packet.Timestamp.Sub(info.FirstSeen)),
					}
				}
			} else {
				sad.connectionTracker[key] = &ConnectionInfo{
					SourceIP:        packet.SrcIP,
					DestIP:          packet.DstIP,
					ConnectionCount: 1,
					FirstSeen:       packet.Timestamp,
					LastSeen:        packet.Timestamp,
				}
			}
			break
		}
	}
	
	return nil
}

// detectBruteForce detects brute force attacks
func (sad *SuspiciousActivityDetector) detectBruteForce(packet *PacketInfo) *SecurityAlert {
	// Check for SSH, FTP, HTTP auth brute force
	if packet.DstPort == 22 || packet.DstPort == 21 || packet.DstPort == 80 {
		key := fmt.Sprintf("%s->%s:%d", packet.SrcIP, packet.DstIP, packet.DstPort)
		
		if info, exists := sad.bruteForceTracker[key]; exists {
			info.AttemptCount++
			info.LastSeen = packet.Timestamp
			
			// Alert if too many attempts
			if info.AttemptCount > 20 && packet.Timestamp.Sub(info.FirstSeen) < time.Minute*10 {
				serviceName := map[uint16]string{22: "SSH", 21: "FTP", 80: "HTTP"}[packet.DstPort]
				return &SecurityAlert{
					Timestamp:   packet.Timestamp,
					Type:        "Brute Force",
					Severity:    "High",
					Description: fmt.Sprintf("Brute force attack detected against %s service on %s", 
						serviceName, packet.DstIP),
					SrcIP:       packet.SrcIP,
					DstIP:       packet.DstIP,
					Details:     fmt.Sprintf("Service: %s, Attempts: %d", serviceName, info.AttemptCount),
				}
			}
		} else {
			sad.bruteForceTracker[key] = &BruteForceInfo{
				SourceIP:     packet.SrcIP,
				TargetIP:     packet.DstIP,
				TargetPort:   packet.DstPort,
				AttemptCount: 1,
				FirstSeen:    packet.Timestamp,
				LastSeen:     packet.Timestamp,
			}
		}
	}
	
	return nil
}

// detectSuspiciousPayload detects suspicious packet payloads
func (sad *SuspiciousActivityDetector) detectSuspiciousPayload(packet *PacketInfo) *SecurityAlert {
	if len(packet.Payload) == 0 {
		return nil
	}
	
	payload := strings.ToLower(string(packet.Payload))
	
	// Check for common attack signatures
	signatures := []struct {
		pattern  string
		attack   string
		severity string
	}{
		{"union select", "SQL Injection", "High"},
		{"<script", "XSS Attack", "Medium"},
		{"../", "Directory Traversal", "Medium"},
		{"cmd.exe", "Command Injection", "High"},
		{"/bin/sh", "Command Injection", "High"},
		{"eval(", "Code Injection", "High"},
	}
	
	for _, sig := range signatures {
		if strings.Contains(payload, sig.pattern) {
			return &SecurityAlert{
				Timestamp:   packet.Timestamp,
				Type:        sig.attack,
				Severity:    sig.severity,
				Description: fmt.Sprintf("%s attempt detected in payload", sig.attack),
				SrcIP:       packet.SrcIP,
				DstIP:       packet.DstIP,
				Details:     fmt.Sprintf("Pattern: %s, Protocol: %s", sig.pattern, packet.Protocol),
			}
		}
	}
	
	return nil
}

// GetAllAlerts returns all detected security alerts
func (sad *SuspiciousActivityDetector) GetAllAlerts() []SecurityAlert {
	sad.mutex.RLock()
	defer sad.mutex.RUnlock()
	
	return sad.alerts
}

// CleanupOldEntries removes old tracking entries to prevent memory leaks
func (sad *SuspiciousActivityDetector) CleanupOldEntries() {
	sad.mutex.Lock()
	defer sad.mutex.Unlock()
	
	now := time.Now()
	cutoff := now.Add(-time.Hour) // Remove entries older than 1 hour
	
	// Clean port scan tracker
	for key, info := range sad.portScanTracker {
		if info.LastSeen.Before(cutoff) {
			delete(sad.portScanTracker, key)
		}
	}
	
	// Clean connection tracker
	for key, info := range sad.connectionTracker {
		if info.LastSeen.Before(cutoff) {
			delete(sad.connectionTracker, key)
		}
	}
	
	// Clean brute force tracker
	for key, info := range sad.bruteForceTracker {
		if info.LastSeen.Before(cutoff) {
			delete(sad.bruteForceTracker, key)
		}
	}
}
