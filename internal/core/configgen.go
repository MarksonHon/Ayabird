package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProxySettings mirrors the v2rayA settings model stored in SQLite.
// These values drive inbound/route/dns generation.
type ProxySettings struct {
	// Transparent proxy mode: "close", "tun", "tproxy", "redirect", "system_proxy"
	Transparent string
	// TransparentType is the fine-grained type when Transparent != "close"
	TransparentType string
	// TUN options
	TunAutoRoute    bool
	TunBypassIfaces string // comma-separated interface names to bypass
	// Routing
	PacMode string // "whitelist" | "gfwlist" | "routingA"
	// Log
	LogLevel string
	// Inbound sniffing: "no" | "yes" | "sniffDomainOnly"
	InboundSniffing string
	// Ports (0 = use built-in defaults)
	// PortNoSplit: mixed socks+http inbound for no-split mode (default 6430)
	// PortSplit:   mixed socks+http inbound for split-routing mode (default 6431)
	PortSocks5 int // maps to no-split inbound
	PortHTTP   int // maps to split-routing inbound
	// Multiplexing
	MuxEnabled     bool
	MuxConcurrency int
}

// GenerateSingBoxConfig generates a sing-box JSON config for the given proxy
// share URL and proxy settings, and writes it to configPath.
func GenerateSingBoxConfig(configPath, rawURL string, s ProxySettings) error {
	proxyOutbound, err := ParseOutbound("proxy", rawURL)
	if err != nil {
		return fmt.Errorf("parse outbound: %w", err)
	}

	cfg := buildSingBoxConfig(proxyOutbound, s)

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(configPath, data, 0o644)
}

// buildSingBoxConfig assembles the full sing-box configuration map.
func buildSingBoxConfig(proxyOutbound map[string]interface{}, s ProxySettings) map[string]interface{} {
	logLevel := s.LogLevel
	if logLevel == "" {
		logLevel = "info"
	}

	// Port for no-split mixed inbound: all traffic goes proxy directly
	portNoSplit := s.PortSocks5
	if portNoSplit == 0 {
		portNoSplit = 6430
	}
	// Port for split-routing mixed inbound: routing rules decide direct vs proxy
	portSplit := s.PortHTTP
	if portSplit == 0 {
		portSplit = 6431
	}

	sniff := s.InboundSniffing != "no" && s.InboundSniffing != ""

	// ── Inbounds ──────────────────────────────────────────────────────────────
	// mixed type handles both SOCKS5 and HTTP CONNECT on the same port.
	inbounds := []map[string]interface{}{
		{
			"type":        "mixed",
			"tag":         "mixed-nosplt-in",
			"listen":      "127.0.0.1",
			"listen_port": portNoSplit,
			"sniff":       sniff,
		},
		{
			"type":        "mixed",
			"tag":         "mixed-split-in",
			"listen":      "127.0.0.1",
			"listen_port": portSplit,
			"sniff":       sniff,
		},
	}

	tunMode := s.TransparentType == "tun" ||
		(s.TransparentType == "" && s.Transparent == "tun")

	if tunMode {
		tunInbound := map[string]interface{}{
			"type":          "tun",
			"tag":           "tun-in",
			"inet4_address": "172.19.0.1/30",
			"inet6_address": "fdfe:dcba:9876::1/126",
			"mtu":           9000,
			"auto_route":    s.TunAutoRoute,
			"strict_route":  false,
			"stack":         "mixed",
			"sniff":         true,
		}
		if s.TunBypassIfaces != "" {
			var ifaces []string
			for _, iface := range strings.Split(s.TunBypassIfaces, ",") {
				if v := strings.TrimSpace(iface); v != "" {
					ifaces = append(ifaces, v)
				}
			}
			if len(ifaces) > 0 {
				tunInbound["exclude_interface"] = ifaces
			}
		}
		inbounds = append(inbounds, tunInbound)
	}

	// ── Outbounds ─────────────────────────────────────────────────────────────
	if s.MuxEnabled && s.MuxConcurrency > 0 {
		proxyOutbound["multiplex"] = map[string]interface{}{
			"enabled":         true,
			"protocol":        "smux",
			"max_connections": s.MuxConcurrency,
		}
	}

	outbounds := []map[string]interface{}{
		proxyOutbound,
		{"type": "direct", "tag": "direct"},
		{"type": "block", "tag": "block"},
		{"type": "dns", "tag": "dns-out"},
	}

	// ── DNS ───────────────────────────────────────────────────────────────────
	dns := buildDNS(tunMode, s.PacMode)

	// ── Route ─────────────────────────────────────────────────────────────────
	route := buildRoute(s.PacMode, tunMode)

	return map[string]interface{}{
		"log": map[string]interface{}{
			"level":     logLevel,
			"timestamp": true,
		},
		"dns":       dns,
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     route,
	}
}

// buildDNS returns the sing-box DNS section.
func buildDNS(tunMode bool, pacMode string) map[string]interface{} {
	servers := []map[string]interface{}{
		{
			"tag":     "remote-dns",
			"address": "tls://8.8.8.8",
			"detour":  "proxy",
		},
		{
			"tag":     "local-dns",
			"address": "https://223.5.5.5/dns-query",
			"detour":  "direct",
		},
		{
			"tag":     "block-dns",
			"address": "rcode://success",
		},
	}

	rules := []map[string]interface{}{
		// Bootstrap: DNS queries for DNS servers themselves go direct
		{
			"outbound": []string{"any"},
			"server":   "local-dns",
		},
		// CN sites resolve locally
		{
			"rule_set": []string{"geosite-cn"},
			"server":   "local-dns",
		},
	}

	if tunMode {
		// Prepend fake-ip server for TUN mode
		servers = append([]map[string]interface{}{
			{
				"tag":     "fakeip-dns",
				"address": "fakeip",
			},
		}, servers...)

		return map[string]interface{}{
			"servers":           servers,
			"rules":             rules,
			"final":             "fakeip-dns",
			"independent_cache": true,
			"fakeip": map[string]interface{}{
				"enabled":     true,
				"inet4_range": "198.18.0.0/15",
				"inet6_range": "fc00::/18",
			},
		}
	}

	return map[string]interface{}{
		"servers":           servers,
		"rules":             rules,
		"final":             "remote-dns",
		"independent_cache": true,
	}
}

// buildRoute returns the sing-box route section.
// For simplicity we use rule-set references for CN geosite/geoip. If the
// rule-set files are not present, sing-box will log a warning but still run.
func buildRoute(pacMode string, tunMode bool) map[string]interface{} {
	// Universal rules that always apply.
	rules := []map[string]interface{}{
		// DNS traffic goes to the DNS outbound.
		{
			"protocol": "dns",
			"outbound": "dns-out",
		},
		// No-split inbound: bypass all routing rules, go proxy directly.
		{
			"inbound":  []string{"mixed-nosplt-in"},
			"outbound": "proxy",
		},
	}

	// Private IPs always go direct.
	if tunMode {
		rules = append(rules, map[string]interface{}{
			"ip_is_private": true,
			"outbound":      "direct",
		})
	}

	ruleSets := []map[string]interface{}{
		{
			"tag":             "geosite-cn",
			"type":            "remote",
			"format":          "binary",
			"url":             "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
			"download_detour": "direct",
		},
		{
			"tag":             "geoip-cn",
			"type":            "remote",
			"format":          "binary",
			"url":             "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
			"download_detour": "direct",
		},
	}

	switch pacMode {
	default: // "whitelist" — bypass CN, proxy the rest
		rules = append(rules,
			map[string]interface{}{
				"rule_set": []string{"geosite-cn"},
				"outbound": "direct",
			},
			map[string]interface{}{
				"rule_set": []string{"geoip-cn"},
				"outbound": "direct",
			},
		)
		return map[string]interface{}{
			"rules":                 rules,
			"rule_set":              ruleSets,
			"final":                 "proxy",
			"auto_detect_interface": true,
		}
	}
}
