package main

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

type TrafficAnalyzer struct {
	config *SnifferConfig
	stats  *TrafficStatistics
	mutex  sync.RWMutex
}

type TrafficStatistics struct {
	StartTime        time.Time            `json:"start_time"`
	EndTime          time.Time            `json:"end_time"`
	TotalPackets     int                  `json:"total_packets"`
	TotalBytes       int64                `json:"total_bytes"`
	ProtocolCounts   map[string]int       `json:"protocol_counts"`
	HostCounts       map[string]int       `json:"host_counts"`
	PortCounts       map[uint16]int       `json:"port_counts"`
	TopHosts         []HostStat           `json:"top_hosts"`
	TopPorts         []PortStat           `json:"top_ports"`
	HTTPRequests     []HTTPRequest        `json:"http_requests"`
	DNSQueries       []DNSQuery           `json:"dns_queries"`
	PacketsPerSecond []PacketRate         `json:"packets_per_second"`
	Connections      map[string]*FlowInfo `json:"connections"`
}

type HostStat struct {
	Host         string `json:"host"`
	PacketCount  int    `json:"packet_count"`
	ByteCount    int64  `json:"byte_count"`
}

type PortStat struct {
	Port        uint16 `json:"port"`
	PacketCount int    `json:"packet_count"`
	Service     string `json:"service"`
}

type HTTPRequest struct {
	Timestamp time.Time `json:"timestamp"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Host      string    `json:"host"`
	UserAgent string    `json:"user_agent"`
	SrcIP     string    `json:"src_ip"`
}

type DNSQuery struct {
	Timestamp time.Time `json:"timestamp"`
	Query     string    `json:"query"`
	QueryType string    `json:"query_type"`
	SrcIP     string    `json:"src_ip"`
}

type PacketRate struct {
	Timestamp    time.Time `json:"timestamp"`
	PacketCount  int       `json:"packet_count"`
	ByteCount    int64     `json:"byte_count"`
}

type FlowInfo struct {
	SrcIP       string    `json:"src_ip"`
	DstIP       string    `json:"dst_ip"`
	SrcPort     uint16    `json:"src_port"`
	DstPort     uint16    `json:"dst_port"`
	Protocol    string    `json:"protocol"`
	StartTime   time.Time `json:"start_time"`
	LastSeen    time.Time `json:"last_seen"`
	PacketCount int       `json:"packet_count"`
	ByteCount   int64     `json:"byte_count"`
}

// NewTrafficAnalyzer creates a new traffic analyzer
func NewTrafficAnalyzer(config *SnifferConfig) *TrafficAnalyzer {
	return &TrafficAnalyzer{
		config: config,
		stats: &TrafficStatistics{
			StartTime:        time.Now(),
			ProtocolCounts:   make(map[string]int),
			HostCounts:       make(map[string]int),
			PortCounts:       make(map[uint16]int),
			HTTPRequests:     make([]HTTPRequest, 0),
			DNSQueries:       make([]DNSQuery, 0),
			PacketsPerSecond: make([]PacketRate, 0),
			Connections:      make(map[string]*FlowInfo),
		},
	}
}

// ProcessPacket analyzes a captured packet
func (ta *TrafficAnalyzer) ProcessPacket(packet *PacketInfo) {
	ta.mutex.Lock()
	defer ta.mutex.Unlock()
	
	// Update basic statistics
	ta.stats.TotalPackets++
	ta.stats.TotalBytes += int64(packet.Length)
	ta.stats.EndTime = packet.Timestamp
	
	// Update protocol counts
	ta.stats.ProtocolCounts[packet.Protocol]++
	
	// Update host counts
	if packet.SrcIP != "" {
		ta.stats.HostCounts[packet.SrcIP]++
	}
	if packet.DstIP != "" {
		ta.stats.HostCounts[packet.DstIP]++
	}
	
	// Update port counts
	if packet.SrcPort != 0 {
		ta.stats.PortCounts[packet.SrcPort]++
	}
	if packet.DstPort != 0 {
		ta.stats.PortCounts[packet.DstPort]++
	}
	
	// Track connections/flows
	flowKey := ta.getFlowKey(packet)
	if flow, exists := ta.stats.Connections[flowKey]; exists {
		flow.LastSeen = packet.Timestamp
		flow.PacketCount++
		flow.ByteCount += int64(packet.Length)
	} else {
		ta.stats.Connections[flowKey] = &FlowInfo{
			SrcIP:       packet.SrcIP,
			DstIP:       packet.DstIP,
			SrcPort:     packet.SrcPort,
			DstPort:     packet.DstPort,
			Protocol:    packet.Protocol,
			StartTime:   packet.Timestamp,
			LastSeen:    packet.Timestamp,
			PacketCount: 1,
			ByteCount:   int64(packet.Length),
		}
	}
	
	// Process HTTP requests
	if packet.HTTPInfo != nil {
		ta.stats.HTTPRequests = append(ta.stats.HTTPRequests, HTTPRequest{
			Timestamp: packet.Timestamp,
			Method:    packet.HTTPInfo.Method,
			URL:       packet.HTTPInfo.URL,
			Host:      packet.HTTPInfo.Host,
			UserAgent: packet.HTTPInfo.UserAgent,
			SrcIP:     packet.SrcIP,
		})
	}
	
	// Process DNS queries
	if packet.DNSInfo != nil {
		ta.stats.DNSQueries = append(ta.stats.DNSQueries, DNSQuery{
			Timestamp: packet.Timestamp,
			Query:     packet.DNSInfo.Query,
			QueryType: packet.DNSInfo.QueryType,
			SrcIP:     packet.SrcIP,
		})
	}
}

// getFlowKey creates a unique key for network flows
func (ta *TrafficAnalyzer) getFlowKey(packet *PacketInfo) string {
	if packet.SrcIP < packet.DstIP {
		return fmt.Sprintf("%s:%d-%s:%d-%s", 
			packet.SrcIP, packet.SrcPort, packet.DstIP, packet.DstPort, packet.Protocol)
	}
	return fmt.Sprintf("%s:%d-%s:%d-%s", 
		packet.DstIP, packet.DstPort, packet.SrcIP, packet.SrcPort, packet.Protocol)
}

// GetStatistics returns current traffic statistics
func (ta *TrafficAnalyzer) GetStatistics() *TrafficStatistics {
	ta.mutex.RLock()
	defer ta.mutex.RUnlock()
	
	// Calculate top hosts
	ta.calculateTopHosts()
	
	// Calculate top ports  
	ta.calculateTopPorts()
	
	return ta.stats
}

// calculateTopHosts finds the most active hosts
func (ta *TrafficAnalyzer) calculateTopHosts() {
	type hostCount struct {
		host  string
		count int
	}
	
	var hosts []hostCount
	for host, count := range ta.stats.HostCounts {
		hosts = append(hosts, hostCount{host: host, count: count})
	}
	
	sort.Slice(hosts, func(i, j int) bool {
		return hosts[i].count > hosts[j].count
	})
	
	ta.stats.TopHosts = make([]HostStat, 0, 10)
	for i, h := range hosts {
		if i >= 10 { break }
		ta.stats.TopHosts = append(ta.stats.TopHosts, HostStat{
			Host:        h.host,
			PacketCount: h.count,
			ByteCount:   0, // Could calculate this if needed
		})
	}
}

// calculateTopPorts finds the most active ports
func (ta *TrafficAnalyzer) calculateTopPorts() {
	type portCount struct {
		port  uint16
		count int
	}
	
	var ports []portCount
	for port, count := range ta.stats.PortCounts {
		ports = append(ports, portCount{port: port, count: count})
	}
	
	sort.Slice(ports, func(i, j int) bool {
		return ports[i].count > ports[j].count
	})
	
	ta.stats.TopPorts = make([]PortStat, 0, 10)
	for i, p := range ports {
		if i >= 10 { break }
		ta.stats.TopPorts = append(ta.stats.TopPorts, PortStat{
			Port:        p.port,
			PacketCount: p.count,
			Service:     ta.getServiceName(p.port),
		})
	}
}

// getServiceName returns the service name for a port
func (ta *TrafficAnalyzer) getServiceName(port uint16) string {
	services := map[uint16]string{
		21:   "FTP",
		22:   "SSH", 
		23:   "Telnet",
		25:   "SMTP",
		53:   "DNS",
		80:   "HTTP",
		110:  "POP3",
		143:  "IMAP",
		443:  "HTTPS",
		993:  "IMAPS",
		995:  "POP3S",
		1433: "MSSQL",
		3306: "MySQL",
		5432: "PostgreSQL",
	}
	
	if service, exists := services[port]; exists {
		return service
	}
	return "Unknown"
}
