package main

import (
	"fmt"
	"time"
	
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type SnifferConfig struct {
	Interface    string
	Filter       string
	OutputFile   string
	Format       string
	PacketCount  int
	Verbose      bool
	ShowStats    bool
	Detection    bool
	Protocols    string
	Duration     time.Duration
	Promiscuous  bool
}

type PacketInfo struct {
	Timestamp   time.Time `json:"timestamp"`
	SrcIP       string    `json:"src_ip"`
	DstIP       string    `json:"dst_ip"`
	SrcPort     uint16    `json:"src_port"`
	DstPort     uint16    `json:"dst_port"`
	Protocol    string    `json:"protocol"`
	Length      int       `json:"length"`
	Payload     []byte    `json:"-"`
	HTTPInfo    *HTTPInfo `json:"http_info,omitempty"`
	DNSInfo     *DNSInfo  `json:"dns_info,omitempty"`
	TCPInfo     *TCPInfo  `json:"tcp_info,omitempty"`
}

type HTTPInfo struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code,omitempty"`
	UserAgent   string `json:"user_agent,omitempty"`
	Host        string `json:"host,omitempty"`
}

type DNSInfo struct {
	Query       string   `json:"query"`
	QueryType   string   `json:"query_type"`
	Response    string   `json:"response,omitempty"`
	ResponseIPs []string `json:"response_ips,omitempty"`
}

type TCPInfo struct {
	Flags       []string `json:"flags"`
	SeqNum      uint32   `json:"seq_num"`
	AckNum      uint32   `json:"ack_num"`
	WindowSize  uint16   `json:"window_size"`
}

type PacketSniffer struct {
	config *SnifferConfig
	handle *pcap.Handle
	active bool
}

type NetworkInterface struct {
	Name        string
	Description string
	Addresses   []string
}

// NewPacketSniffer creates a new packet sniffer
func NewPacketSniffer(config *SnifferConfig) (*PacketSniffer, error) {
	// Open capture handle
	handle, err := pcap.OpenLive(
		config.Interface,
		65536,  // snapshot length
		config.Promiscuous,
		pcap.BlockForever,
	)
	if err != nil {
		return nil, fmt.Errorf("error opening interface %s: %v", config.Interface, err)
	}
	
	// Set BPF filter if specified
	if config.Filter != "" {
		err = handle.SetBPFFilter(config.Filter)
		if err != nil {
			handle.Close()
			return nil, fmt.Errorf("error setting BPF filter '%s': %v", config.Filter, err)
		}
	}
	
	return &PacketSniffer{
		config: config,
		handle: handle,
		active: false,
	}, nil
}

// StartCapture begins packet capture
func (ps *PacketSniffer) StartCapture(packetChan chan<- *PacketInfo) error {
	ps.active = true
	packetSource := gopacket.NewPacketSource(ps.handle, ps.handle.LinkType())
	
	for packet := range packetSource.Packets() {
		if !ps.active {
			break
		}
		
		packetInfo := ps.parsePacket(packet)
		if packetInfo != nil {
			select {
			case packetChan <- packetInfo:
			default:
				// Channel full, skip packet
			}
		}
	}
	
	return nil
}

// parsePacket extracts information from a captured packet
func (ps *PacketSniffer) parsePacket(packet gopacket.Packet) *PacketInfo {
	info := &PacketInfo{
		Timestamp: packet.Metadata().Timestamp,
		Length:    packet.Metadata().Length,
	}
	
	// Parse network layer (IP)
	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip, _ := ipLayer.(*layers.IPv4)
		info.SrcIP = ip.SrcIP.String()
		info.DstIP = ip.DstIP.String()
		info.Protocol = ip.Protocol.String()
	} else if ipLayer := packet.Layer(layers.LayerTypeIPv6); ipLayer != nil {
		ip, _ := ipLayer.(*layers.IPv6)
		info.SrcIP = ip.SrcIP.String()
		info.DstIP = ip.DstIP.String()
		info.Protocol = ip.NextHeader.String()
	}
	
	// Parse transport layer
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)
		info.SrcPort = uint16(tcp.SrcPort)
		info.DstPort = uint16(tcp.DstPort)
		info.Protocol = "TCP"
		
		// Parse TCP details
		info.TCPInfo = &TCPInfo{
			SeqNum:     tcp.Seq,
			AckNum:     tcp.Ack,
			WindowSize: tcp.Window,
			Flags:      ps.parseTCPFlags(tcp),
		}
		
		// Check for HTTP
		if tcp.DstPort == 80 || tcp.SrcPort == 80 || tcp.DstPort == 8080 || tcp.SrcPort == 8080 {
			if httpInfo := ps.parseHTTP(tcp.Payload); httpInfo != nil {
				info.HTTPInfo = httpInfo
				info.Protocol = "HTTP"
			}
		}
		
	} else if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp, _ := udpLayer.(*layers.UDP)
		info.SrcPort = uint16(udp.SrcPort)
		info.DstPort = uint16(udp.DstPort)
		info.Protocol = "UDP"
		
		// Check for DNS
		if udp.DstPort == 53 || udp.SrcPort == 53 {
			if dnsInfo := ps.parseDNS(udp.Payload); dnsInfo != nil {
				info.DNSInfo = dnsInfo
				info.Protocol = "DNS"
			}
		}
		
	} else if icmpLayer := packet.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
		info.Protocol = "ICMP"
	}
	
	// Store payload for analysis
	if appLayer := packet.ApplicationLayer(); appLayer != nil {
		info.Payload = appLayer.Payload()
	}
	
	return info
}

// parseTCPFlags extracts TCP flags
func (ps *PacketSniffer) parseTCPFlags(tcp *layers.TCP) []string {
	var flags []string
	if tcp.FIN { flags = append(flags, "FIN") }
	if tcp.SYN { flags = append(flags, "SYN") }
	if tcp.RST { flags = append(flags, "RST") }
	if tcp.PSH { flags = append(flags, "PSH") }
	if tcp.ACK { flags = append(flags, "ACK") }
	if tcp.URG { flags = append(flags, "URG") }
	return flags
}

// parseHTTP extracts HTTP information from payload
func (ps *PacketSniffer) parseHTTP(payload []byte) *HTTPInfo {
	if len(payload) < 10 {
		return nil
	}
	
	payloadStr := string(payload)
	
	// Simple HTTP parsing (could be more sophisticated)
	if len(payloadStr) > 4 {
		if payloadStr[:4] == "GET " || payloadStr[:5] == "POST " || payloadStr[:4] == "PUT " {
			lines := []string{}
			for i, line := range []string{payloadStr} {
				if i > 10 { break } // Limit parsing
				lines = append(lines, line)
			}
			
			if len(lines) > 0 {
				parts := []string{lines[0]}
				if len(parts) >= 2 {
					return &HTTPInfo{
						Method: parts[0],
						URL:    parts[1],
					}
				}
			}
		}
	}
	
	return nil
}

// parseDNS extracts DNS information from payload
func (ps *PacketSniffer) parseDNS(payload []byte) *DNSInfo {
	// Simple DNS parsing - in a real implementation you'd use a proper DNS parser
	if len(payload) < 12 { // DNS header is 12 bytes
		return nil
	}
	
	return &DNSInfo{
		Query:     "DNS_Query",
		QueryType: "A",
	}
}

// Stop stops the packet capture
func (ps *PacketSniffer) Stop() {
	ps.active = false
	if ps.handle != nil {
		ps.handle.Close()
	}
}

// getNetworkInterfaces returns available network interfaces
func getNetworkInterfaces() ([]NetworkInterface, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	
	var interfaces []NetworkInterface
	for _, device := range devices {
		var addresses []string
		for _, addr := range device.Addresses {
			addresses = append(addresses, addr.IP.String())
		}
		
		interfaces = append(interfaces, NetworkInterface{
			Name:        device.Name,
			Description: device.Description,
			Addresses:   addresses,
		})
	}
	
	return interfaces, nil
}
