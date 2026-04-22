package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	DefaultUserAgent = "Ayabird, v2rayN liked client"
)

// Node represents a proxy node
type Node struct {
	Name     string                 `json:"name"`
	Type     string                 `json:"type"`
	Server   string                 `json:"server"`
	Port     int                    `json:"port"`
	Config   map[string]interface{} `json:"config"`
	Protocol string                 `json:"protocol"`
}

// Subscription represents a subscription source
type Subscription struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Type      string    `json:"type"`
	Enable    bool      `json:"enable"`
	UpdatedAt time.Time `json:"updated_at"`
	Nodes     []Node    `json:"nodes"`
}

// Manager manages subscriptions
type Manager struct {
	subscriptions map[string]*Subscription
	mu            sync.RWMutex
}

// NewManager creates a new subscription manager
func NewManager() *Manager {
	return &Manager{
		subscriptions: make(map[string]*Subscription),
	}
}

// AddSubscription adds a new subscription
func (m *Manager) AddSubscription(name, url, subType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.subscriptions[name]; exists {
		return fmt.Errorf("subscription %s already exists", name)
	}

	sub := &Subscription{
		Name:   name,
		URL:    url,
		Type:   subType,
		Enable: true,
		Nodes:  []Node{},
	}

	m.subscriptions[name] = sub
	return nil
}

// UpdateSubscription updates a subscription
func (m *Manager) UpdateSubscription(name string) error {
	m.mu.RLock()
	sub, exists := m.subscriptions[name]
	m.mu.RUnlock()
	if !exists {
		return fmt.Errorf("subscription %s not found", name)
	}

	if !sub.Enable {
		return fmt.Errorf("subscription %s is disabled", name)
	}

	nodes, err := m.fetchSubscription(sub.URL, sub.Type)
	if err != nil {
		return fmt.Errorf("failed to fetch subscription: %w", err)
	}

	m.mu.Lock()
	sub.Nodes = nodes
	sub.UpdatedAt = time.Now()
	m.mu.Unlock()

	log.Infof("Updated subscription %s, got %d nodes", name, len(nodes))
	return nil
}

// fetchSubscription fetches and parses subscription content
func (m *Manager) fetchSubscription(url, subType string) ([]Node, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// Parse based on subscription type
	switch subType {
	case "v2rayN":
		return m.parseV2rayN(body)
	default:
		return nil, fmt.Errorf("unsupported subscription type: %s", subType)
	}
}

// parseV2rayN parses v2rayN format subscription
func (m *Manager) parseV2rayN(data []byte) ([]Node, error) {
	// Decode base64
	decoded, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		// Try without base64 decoding
		decoded = data
	}

	lines := strings.Split(string(decoded), "\n")
	var nodes []Node

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		node, err := m.parseV2rayNLine(line)
		if err != nil {
			log.Warnf("Failed to parse line: %v", err)
			continue
		}

		nodes = append(nodes, node)
	}

	return nodes, nil
}

// parseV2rayNLine parses a single proxy share URL line into a Node.
func (m *Manager) parseV2rayNLine(line string) (Node, error) {
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "vmess://"):
		return parseVmess(line)
	case strings.HasPrefix(lower, "vless://"):
		return parseGenericURI(line, "vless")
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(line)
	case strings.HasPrefix(lower, "trojan://"):
		return parseGenericURI(line, "trojan")
	case strings.HasPrefix(lower, "tuic://"):
		return parseGenericURI(line, "tuic")
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseGenericURI(line, "hysteria2")
	case strings.HasPrefix(lower, "socks5://"):
		return parseGenericURI(line, "socks5")
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseGenericURI(line, "http")
	case strings.HasPrefix(lower, "anytls://"):
		return parseGenericURI(line, "anytls")
	}
	return Node{}, fmt.Errorf("unsupported protocol: %s", line)
}

// parseGenericURI parses proxy share URLs of the form:
//
//	scheme://[userinfo@]host:port[?params][#name]
func parseGenericURI(raw, protoName string) (Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Node{}, fmt.Errorf("parse %s url: %w", protoName, err)
	}
	host := u.Hostname()
	if host == "" {
		return Node{}, fmt.Errorf("empty host in %s url", protoName)
	}
	portStr := u.Port()
	port := 0
	if portStr != "" {
		port, err = strconv.Atoi(portStr)
		if err != nil {
			return Node{}, fmt.Errorf("invalid port in %s url: %w", protoName, err)
		}
	}
	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", protoName, host, port)
	} else {
		decoded, derr := url.PathUnescape(name)
		if derr == nil {
			name = decoded
		}
	}
	return Node{
		Name:     name,
		Type:     protoName,
		Protocol: protoName,
		Server:   host,
		Port:     port,
		Config:   map[string]interface{}{"url": raw},
	}, nil
}

// parseVmess parses a v2rayN-format VMess URL: vmess://BASE64(json)
func parseVmess(raw string) (Node, error) {
	b64 := strings.TrimPrefix(strings.TrimPrefix(raw, "vmess://"), "vmess://")
	// try standard, then raw/url-safe variants
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(b64)
	}
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(b64)
	}
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(b64)
	}
	if err != nil {
		return Node{}, fmt.Errorf("vmess base64 decode: %w", err)
	}

	var v struct {
		PS   string      `json:"ps"`
		Add  string      `json:"add"`
		Port interface{} `json:"port"`
	}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return Node{}, fmt.Errorf("vmess json decode: %w", err)
	}
	port := 0
	switch p := v.Port.(type) {
	case float64:
		port = int(p)
	case string:
		port, _ = strconv.Atoi(p)
	}
	name := v.PS
	if name == "" {
		name = fmt.Sprintf("vmess-%s:%d", v.Add, port)
	}
	return Node{
		Name:     name,
		Type:     "vmess",
		Protocol: "vmess",
		Server:   v.Add,
		Port:     port,
		Config:   map[string]interface{}{"url": raw, "raw": string(decoded)},
	}, nil
}

// parseShadowsocks handles the various SS URL formats:
//
//	ss://BASE64(method:password)@host:port#name
//	ss://BASE64(method:password@host:port)#name
//	ss://method:password@host:port#name  (SIP002)
func parseShadowsocks(raw string) (Node, error) {
	// Try standard URL parse first (SIP002: ss://method:pass@host:port#name)
	u, err := url.Parse(raw)
	if err == nil && u.Hostname() != "" {
		host := u.Hostname()
		portStr := u.Port()
		port, _ := strconv.Atoi(portStr)
		name := u.Fragment
		if name == "" {
			name = fmt.Sprintf("ss-%s:%d", host, port)
		} else {
			if dec, de := url.PathUnescape(name); de == nil {
				name = dec
			}
		}
		return Node{
			Name:     name,
			Type:     "shadowsocks",
			Protocol: "shadowsocks",
			Server:   host,
			Port:     port,
			Config:   map[string]interface{}{"url": raw},
		}, nil
	}

	// Legacy format: ss://BASE64#name
	rest := strings.TrimPrefix(raw, "ss://")
	name := ""
	if idx := strings.LastIndex(rest, "#"); idx >= 0 {
		name = rest[idx+1:]
		rest = rest[:idx]
	}
	decoded, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(rest)
	}
	if err != nil {
		return Node{}, fmt.Errorf("ss base64 decode: %w", err)
	}
	// decoded is "method:password@host:port"
	atIdx := strings.LastIndex(string(decoded), "@")
	if atIdx < 0 {
		return Node{}, fmt.Errorf("ss: missing @ in decoded content")
	}
	hostPort := string(decoded)[atIdx+1:]
	host, portStr, serr := splitHostPort(hostPort)
	if serr != nil {
		return Node{}, fmt.Errorf("ss hostport: %w", serr)
	}
	port, _ := strconv.Atoi(portStr)
	if name == "" {
		name = fmt.Sprintf("ss-%s:%d", host, port)
	} else {
		if dec, de := url.PathUnescape(name); de == nil {
			name = dec
		}
	}
	return Node{
		Name:     name,
		Type:     "shadowsocks",
		Protocol: "shadowsocks",
		Server:   host,
		Port:     port,
		Config:   map[string]interface{}{"url": raw},
	}, nil
}

// splitHostPort splits "host:port", handling IPv6 brackets.
func splitHostPort(hostPort string) (host, port string, err error) {
	if strings.HasPrefix(hostPort, "[") {
		// IPv6
		end := strings.LastIndex(hostPort, "]")
		if end < 0 {
			return "", "", fmt.Errorf("invalid IPv6 address")
		}
		host = hostPort[1:end]
		rest := hostPort[end+1:]
		if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		}
		return
	}
	colonIdx := strings.LastIndex(hostPort, ":")
	if colonIdx < 0 {
		return hostPort, "", nil
	}
	return hostPort[:colonIdx], hostPort[colonIdx+1:], nil
}

// GetAllNodes returns all nodes from all enabled subscriptions
func (m *Manager) GetAllNodes() []Node {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var nodes []Node
	for _, sub := range m.subscriptions {
		if sub.Enable {
			nodes = append(nodes, sub.Nodes...)
		}
	}
	return nodes
}

// GetSubscriptions returns all subscriptions
func (m *Manager) GetSubscriptions() []*Subscription {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var subs []*Subscription
	for _, sub := range m.subscriptions {
		subs = append(subs, sub)
	}
	return subs
}

// ParseShareURL parses a single proxy share URL into a Node (package-level helper).
func ParseShareURL(line string) (Node, error) {
	m := &Manager{}
	return m.parseV2rayNLine(line)
}

// GetSubscription returns one subscription by name
func (m *Manager) GetSubscription(name string) (*Subscription, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sub, exists := m.subscriptions[name]
	if !exists {
		return nil, false
	}
	return sub, true
}
