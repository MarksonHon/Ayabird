package core

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParseOutbound converts a proxy share URL into a sing-box outbound configuration map.
// tag is the sing-box outbound tag (e.g. "proxy").
func ParseOutbound(tag, rawURL string) (map[string]interface{}, error) {
	lower := strings.ToLower(rawURL)
	switch {
	case strings.HasPrefix(lower, "vmess://"):
		return parseVmessOutbound(tag, rawURL)
	case strings.HasPrefix(lower, "vless://"):
		return parseVlessOutbound(tag, rawURL)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocksOutbound(tag, rawURL)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanOutbound(tag, rawURL)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTuicOutbound(tag, rawURL)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2Outbound(tag, rawURL)
	case strings.HasPrefix(lower, "socks5://"):
		return parseSocks5Outbound(tag, rawURL)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseHTTPOutbound(tag, rawURL)
	case strings.HasPrefix(lower, "anytls://"):
		return parseAnyTLSOutbound(tag, rawURL)
	}
	return nil, fmt.Errorf("unsupported protocol in URL: %s", rawURL)
}

// ─── TLS helper ──────────────────────────────────────────────────────────────

func buildTLS(serverName string, insecure bool, alpn []string, fingerprint string) map[string]interface{} {
	tls := map[string]interface{}{"enabled": true}
	if serverName != "" {
		tls["server_name"] = serverName
	}
	if insecure {
		tls["insecure"] = true
	}
	if len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if fingerprint != "" {
		tls["utls"] = map[string]interface{}{
			"enabled":     true,
			"fingerprint": fingerprint,
		}
	}
	return tls
}

// ─── Transport helper ─────────────────────────────────────────────────────────

// buildTransport creates a sing-box transport object for the given network type.
// Returns nil if netType is empty or "tcp".
func buildTransport(netType, path, host, serviceName string) map[string]interface{} {
	switch strings.ToLower(netType) {
	case "ws", "websocket":
		t := map[string]interface{}{"type": "ws"}
		if path != "" {
			t["path"] = path
		}
		if host != "" {
			t["headers"] = map[string]interface{}{"Host": host}
		}
		return t
	case "h2", "http":
		t := map[string]interface{}{"type": "http"}
		if host != "" {
			t["host"] = []string{host}
		}
		if path != "" {
			t["path"] = path
		}
		return t
	case "grpc":
		t := map[string]interface{}{"type": "grpc"}
		name := serviceName
		if name == "" {
			name = path
		}
		if name != "" {
			t["service_name"] = name
		}
		return t
	case "httpupgrade":
		t := map[string]interface{}{"type": "httpupgrade"}
		if path != "" {
			t["path"] = path
		}
		if host != "" {
			t["host"] = host
		}
		return t
	}
	return nil
}

// ─── VMess ────────────────────────────────────────────────────────────────────

func parseVmessOutbound(tag, rawURL string) (map[string]interface{}, error) {
	b64 := strings.TrimPrefix(rawURL, "vmess://")

	// Try all base64 encoding variants.
	var decoded []byte
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if d, err := enc.DecodeString(b64); err == nil {
			decoded = d
			break
		}
	}
	if decoded == nil {
		return nil, fmt.Errorf("vmess: base64 decode failed")
	}

	var v struct {
		PS   string      `json:"ps"`
		Add  string      `json:"add"`
		Port interface{} `json:"port"`
		ID   string      `json:"id"`
		Aid  interface{} `json:"aid"`
		Scy  string      `json:"scy"`
		Net  string      `json:"net"`
		Type string      `json:"type"`
		Host string      `json:"host"`
		Path string      `json:"path"`
		TLS  string      `json:"tls"`
		SNI  string      `json:"sni"`
		ALPN string      `json:"alpn"`
		FP   string      `json:"fp"`
	}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return nil, fmt.Errorf("vmess: JSON decode: %w", err)
	}

	port := parsePortIface(v.Port)
	alterId := 0
	switch a := v.Aid.(type) {
	case float64:
		alterId = int(a)
	case string:
		alterId, _ = strconv.Atoi(a)
	}

	security := v.Scy
	if security == "" {
		security = "auto"
	}

	out := map[string]interface{}{
		"type":        "vmess",
		"tag":         tag,
		"server":      v.Add,
		"server_port": port,
		"uuid":        v.ID,
		"security":    security,
		"alter_id":    alterId,
	}

	// TLS
	if v.TLS == "tls" || v.TLS == "xtls" {
		sni := v.SNI
		if sni == "" {
			sni = v.Host
		}
		var alpn []string
		if v.ALPN != "" {
			alpn = strings.Split(v.ALPN, ",")
		}
		out["tls"] = buildTLS(sni, false, alpn, v.FP)
	}

	// Transport
	if t := buildTransport(v.Net, v.Path, v.Host, ""); t != nil {
		out["transport"] = t
	}

	return out, nil
}

// ─── VLESS ────────────────────────────────────────────────────────────────────

func parseVlessOutbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()

	out := map[string]interface{}{
		"type":        "vless",
		"tag":         tag,
		"server":      u.Hostname(),
		"server_port": port,
		"uuid":        u.User.Username(),
	}
	if flow := q.Get("flow"); flow != "" {
		out["flow"] = flow
	}

	security := strings.ToLower(q.Get("security"))
	switch security {
	case "tls", "xtls":
		sni := firstNonEmpty(q.Get("sni"), q.Get("host"))
		insecure := q.Get("allowInsecure") == "1" || q.Get("insecure") == "1"
		var alpn []string
		if a := q.Get("alpn"); a != "" {
			alpn = strings.Split(a, ",")
		}
		out["tls"] = buildTLS(sni, insecure, alpn, q.Get("fp"))
	case "reality":
		sni := firstNonEmpty(q.Get("sni"), q.Get("host"))
		tls := buildTLS(sni, false, nil, q.Get("fp"))
		tls["reality"] = map[string]interface{}{
			"enabled":    true,
			"public_key": q.Get("pbk"),
			"short_id":   q.Get("sid"),
		}
		out["tls"] = tls
	}

	// Transport
	netType := q.Get("type")
	svcName := firstNonEmpty(q.Get("serviceName"), q.Get("service_name"))
	if t := buildTransport(netType, q.Get("path"), q.Get("host"), svcName); t != nil {
		out["transport"] = t
	}

	return out, nil
}

// ─── Shadowsocks ──────────────────────────────────────────────────────────────

func parseShadowsocksOutbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("ss: URL parse: %w", err)
	}

	var method, password, server string
	var port int

	if u.Hostname() != "" {
		// SIP002: ss://[method:password@]host:port or ss://BASE64(method:password)@host:port
		server = u.Hostname()
		port, _ = strconv.Atoi(u.Port())

		uname := u.User.Username()
		pass, hasPass := u.User.Password()
		if hasPass {
			method = uname
			password = pass
		} else {
			// Try to base64-decode userinfo as "method:password"
			for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
				if d, derr := enc.DecodeString(uname); derr == nil {
					parts := strings.SplitN(string(d), ":", 2)
					if len(parts) == 2 {
						method = parts[0]
						password = parts[1]
						break
					}
				}
			}
			if method == "" {
				method = uname
			}
		}
	} else {
		// Legacy: ss://BASE64(method:password@host:port)#name
		rest := strings.TrimPrefix(rawURL, "ss://")
		if idx := strings.LastIndex(rest, "#"); idx >= 0 {
			rest = rest[:idx]
		}
		var decoded []byte
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
			if d, err := enc.DecodeString(rest); err == nil {
				decoded = d
				break
			}
		}
		if decoded == nil {
			return nil, fmt.Errorf("ss: base64 decode failed")
		}
		s := string(decoded)
		atIdx := strings.LastIndex(s, "@")
		if atIdx < 0 {
			return nil, fmt.Errorf("ss: no @ in decoded content")
		}
		cred := s[:atIdx]
		hostPort := s[atIdx+1:]
		colonIdx := strings.LastIndex(cred, ":")
		if colonIdx >= 0 {
			method = cred[:colonIdx]
			password = cred[colonIdx+1:]
		}
		h, p, _ := splitHostPort(hostPort)
		server = h
		port, _ = strconv.Atoi(p)
	}

	return map[string]interface{}{
		"type":        "shadowsocks",
		"tag":         tag,
		"server":      server,
		"server_port": port,
		"method":      method,
		"password":    password,
	}, nil
}

// ─── Trojan ───────────────────────────────────────────────────────────────────

func parseTrojanOutbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("trojan: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()

	sni := firstNonEmpty(q.Get("sni"), q.Get("host"), u.Hostname())
	insecure := q.Get("allowInsecure") == "1" || q.Get("insecure") == "1"
	var alpn []string
	if a := q.Get("alpn"); a != "" {
		alpn = strings.Split(a, ",")
	}

	out := map[string]interface{}{
		"type":        "trojan",
		"tag":         tag,
		"server":      u.Hostname(),
		"server_port": port,
		"password":    u.User.Username(),
		"tls":         buildTLS(sni, insecure, alpn, q.Get("fp")),
	}

	netType := q.Get("type")
	svcName := firstNonEmpty(q.Get("serviceName"), q.Get("service_name"))
	if t := buildTransport(netType, q.Get("path"), q.Get("host"), svcName); t != nil {
		out["transport"] = t
	}

	return out, nil
}

// ─── TUIC ─────────────────────────────────────────────────────────────────────

func parseTuicOutbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("tuic: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()

	uuid := u.User.Username()
	password, _ := u.User.Password()

	sni := firstNonEmpty(q.Get("sni"), u.Hostname())
	var alpn []string
	if a := q.Get("alpn"); a != "" {
		alpn = strings.Split(a, ",")
	}
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}

	cc := q.Get("congestion_control")
	if cc == "" {
		cc = "bbr"
	}

	out := map[string]interface{}{
		"type":               "tuic",
		"tag":                tag,
		"server":             u.Hostname(),
		"server_port":        port,
		"uuid":               uuid,
		"password":           password,
		"congestion_control": cc,
		"zero_rtt_handshake": false,
		"tls":                buildTLS(sni, q.Get("allowInsecure") == "1", alpn, ""),
	}
	if udpMode := q.Get("udp_relay_mode"); udpMode != "" {
		out["udp_relay_mode"] = udpMode
	}
	return out, nil
}

// ─── Hysteria2 ────────────────────────────────────────────────────────────────

func parseHysteria2Outbound(tag, rawURL string) (map[string]interface{}, error) {
	normalized := rawURL
	if strings.HasPrefix(strings.ToLower(rawURL), "hy2://") {
		normalized = "hysteria2://" + rawURL[6:]
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()

	password := u.User.Username()
	if p, ok := u.User.Password(); ok {
		password = p
	}

	sni := firstNonEmpty(q.Get("sni"), u.Hostname())
	insecure := q.Get("insecure") == "1" || q.Get("allowInsecure") == "1"

	out := map[string]interface{}{
		"type":        "hysteria2",
		"tag":         tag,
		"server":      u.Hostname(),
		"server_port": port,
		"password":    password,
		"tls":         buildTLS(sni, insecure, nil, ""),
	}

	if obfsType := q.Get("obfs"); obfsType != "" {
		obfsPwd := firstNonEmpty(q.Get("obfs-password"), q.Get("obfsParam"))
		out["obfs"] = map[string]interface{}{
			"type":     obfsType,
			"password": obfsPwd,
		}
	}

	return out, nil
}

// ─── SOCKS5 ───────────────────────────────────────────────────────────────────

func parseSocks5Outbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("socks5: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	out := map[string]interface{}{
		"type":        "socks",
		"tag":         tag,
		"server":      u.Hostname(),
		"server_port": port,
		"version":     "5",
	}
	if u.User != nil {
		out["username"] = u.User.Username()
		if p, ok := u.User.Password(); ok {
			out["password"] = p
		}
	}
	return out, nil
}

// ─── HTTP / HTTPS ─────────────────────────────────────────────────────────────

func parseHTTPOutbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	out := map[string]interface{}{
		"type":        "http",
		"tag":         tag,
		"server":      u.Hostname(),
		"server_port": port,
	}
	if u.User != nil {
		out["username"] = u.User.Username()
		if p, ok := u.User.Password(); ok {
			out["password"] = p
		}
	}
	if u.Scheme == "https" {
		out["tls"] = buildTLS(u.Hostname(), false, nil, "")
	}
	return out, nil
}

// ─── AnyTLS ───────────────────────────────────────────────────────────────────

func parseAnyTLSOutbound(tag, rawURL string) (map[string]interface{}, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("anytls: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()
	sni := firstNonEmpty(q.Get("sni"), u.Hostname())
	insecure := q.Get("insecure") == "1" || q.Get("allowInsecure") == "1"

	out := map[string]interface{}{
		"type":        "anytls",
		"tag":         tag,
		"server":      u.Hostname(),
		"server_port": port,
		"password":    u.User.Username(),
		"tls":         buildTLS(sni, insecure, nil, q.Get("fp")),
	}
	return out, nil
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func parsePortIface(v interface{}) int {
	switch p := v.(type) {
	case float64:
		return int(p)
	case string:
		n, _ := strconv.Atoi(p)
		return n
	}
	return 0
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func splitHostPort(hostPort string) (host, port string, err error) {
	if strings.HasPrefix(hostPort, "[") {
		end := strings.LastIndex(hostPort, "]")
		if end < 0 {
			return "", "", fmt.Errorf("invalid IPv6 address")
		}
		host = hostPort[1:end]
		if rest := hostPort[end+1:]; strings.HasPrefix(rest, ":") {
			port = rest[1:]
		}
		return
	}
	idx := strings.LastIndex(hostPort, ":")
	if idx < 0 {
		return hostPort, "", nil
	}
	return hostPort[:idx], hostPort[idx+1:], nil
}
