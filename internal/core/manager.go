package core

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"ayabird/internal/loadbalance"
	"ayabird/internal/storage"
	"ayabird/internal/subscription"

	log "github.com/sirupsen/logrus"
)

// Manager manages the sing-box core process and related components.
type Manager struct {
	subManager  *subscription.Manager
	loadBalance *loadbalance.LoadBalancer
	store       *storage.Store
	coreBinary  string
	configPath  string
	cmd         *exec.Cmd
	running     bool
	mu          sync.RWMutex
}

// NewManager creates a new core manager.
func NewManager(strategy loadbalance.Strategy, coreBinary string) *Manager {
	if strategy == "" {
		strategy = loadbalance.RoundRobin
	}
	return &Manager{
		subManager:  subscription.NewManager(),
		loadBalance: loadbalance.NewLoadBalancer(strategy),
		coreBinary:  coreBinary,
	}
}

// SetStore provides the SQLite store used during config generation.
func (m *Manager) SetStore(store *storage.Store) {
	m.store = store
}

// SetConfigPath sets the path where the generated sing-box JSON will be written.
func (m *Manager) SetConfigPath(path string) {
	m.configPath = path
}

// Initialize initialises the core manager (currently a no-op placeholder).
func (m *Manager) Initialize() error {
	log.Infof("Core manager initialised, binary: %s", m.coreBinary)
	return nil
}

// Start generates the sing-box config and spawns the core process.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		return fmt.Errorf("core already running")
	}
	if m.store == nil {
		return fmt.Errorf("store not initialised — call SetStore first")
	}

	// ── 1. Resolve active node ────────────────────────────────────────────────
	activeID := m.store.GetActiveNodeID()
	if activeID == 0 {
		return fmt.Errorf("no active node selected — please select a server first")
	}
	node, err := m.store.GetNodeByID(activeID)
	if err != nil {
		return fmt.Errorf("get active node (id=%d): %w", activeID, err)
	}
	rawURL, _ := node.Config["url"].(string)
	if rawURL == "" {
		return fmt.Errorf("active node has no URL (type=%s, name=%s)", node.Type, node.Name)
	}

	// ── 2. Read proxy settings ────────────────────────────────────────────────
	settings, _ := m.store.ListSettings()
	proxySettings := settingsToProxy(settings)

	// ── 3. Generate config file ───────────────────────────────────────────────
	configPath := m.configPath
	if configPath == "" {
		configPath = "data/ayabird-core.json"
	}
	if err := GenerateSingBoxConfig(configPath, rawURL, proxySettings); err != nil {
		return fmt.Errorf("generate sing-box config: %w", err)
	}
	log.Infof("sing-box config written to %s (node=%s)", configPath, node.Name)

	// ── 4. Check binary ───────────────────────────────────────────────────────
	if _, err := os.Stat(m.coreBinary); err != nil {
		return fmt.Errorf("core binary not found: %s (%w)", m.coreBinary, err)
	}

	// ── 5. Launch the process ─────────────────────────────────────────────────
	cmd := exec.Command(m.coreBinary, "run", "-c", configPath)
	cmd.Stdout = newLogWriter("[core] ")
	cmd.Stderr = newLogWriter("[core] ")

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start core process: %w", err)
	}
	m.cmd = cmd
	m.running = true
	log.Infof("Core started (pid=%d)", cmd.Process.Pid)

	// Watch for unexpected process exit in the background.
	go func() {
		err := cmd.Wait()
		m.mu.Lock()
		wasRunning := m.running
		m.running = false
		m.cmd = nil
		m.mu.Unlock()
		if wasRunning {
			if err != nil {
				log.Warnf("Core process exited unexpectedly: %v", err)
			} else {
				log.Info("Core process exited cleanly")
			}
		}
	}()

	return nil
}

// Stop kills the running core process.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running || m.cmd == nil || m.cmd.Process == nil {
		m.running = false
		m.cmd = nil
		return nil
	}

	proc := m.cmd.Process

	// Kill the process (cross-platform).
	_ = proc.Kill()

	// Wait for it to actually exit (up to 5 s).
	done := make(chan struct{}, 1)
	go func() {
		_, _ = proc.Wait()
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Warn("Core process did not exit after 5 s; continuing anyway")
	}

	m.running = false
	m.cmd = nil
	log.Info("Core stopped")
	return nil
}

// IsRunning returns whether the core process is currently running.
func (m *Manager) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// ── Subscription / loadbalance delegation ─────────────────────────────────────

func (m *Manager) GetSubscriptionManager() *subscription.Manager {
	return m.subManager
}

func (m *Manager) GetLoadBalancer() *loadbalance.LoadBalancer {
	return m.loadBalance
}

func (m *Manager) AddSubscription(name, url, subType string) error {
	return m.subManager.AddSubscription(name, url, subType)
}

func (m *Manager) UpdateSubscription(name string) error {
	if err := m.subManager.UpdateSubscription(name); err != nil {
		return err
	}
	m.loadBalance.SetNodes(m.subManager.GetAllNodes())
	return nil
}

func (m *Manager) GetSubscription(name string) (*subscription.Subscription, bool) {
	return m.subManager.GetSubscription(name)
}

func (m *Manager) SetStrategy(strategy loadbalance.Strategy) {
	m.loadBalance.SetStrategy(strategy)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// settingsToProxy converts a settings map (keys as stored in SQLite by
// the v2rayA-compat /setting handler) into a ProxySettings struct.
func settingsToProxy(settings map[string]string) ProxySettings {
	ps := ProxySettings{
		Transparent:     settings["transparent"],
		TransparentType: settings["transparentType"],
		PacMode:         settings["pacMode"],
		LogLevel:        settings["logLevel"],
		InboundSniffing: settings["inboundSniffing"],
		TunBypassIfaces: settings["tunBypassInterfaces"],
	}
	// tunAutoRoute defaults to true when not set
	if settings["tunAutoRoute"] == "" || settings["tunAutoRoute"] == "true" {
		ps.TunAutoRoute = true
	}
	if settings["muxOn"] == "yes" {
		ps.MuxEnabled = true
	}
	if n, err := strconv.Atoi(settings["mux"]); err == nil && n > 0 {
		ps.MuxConcurrency = n
	}
	if n, err := strconv.Atoi(settings["port_socks5"]); err == nil && n > 0 {
		ps.PortSocks5 = n
	}
	if n, err := strconv.Atoi(settings["port_http"]); err == nil && n > 0 {
		ps.PortHTTP = n
	}
	return ps
}

// logWriter pipes a process's stdout/stderr to logrus.
type logWriter struct {
	prefix string
	buf    []byte
}

func newLogWriter(prefix string) io.Writer {
	return &logWriter{prefix: prefix}
}

func (lw *logWriter) Write(p []byte) (n int, err error) {
	lw.buf = append(lw.buf, p...)
	for {
		idx := strings.IndexByte(string(lw.buf), '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimRight(string(lw.buf[:idx]), "\r")
		lw.buf = lw.buf[idx+1:]
		if line != "" {
			log.Info(lw.prefix + line)
		}
	}
	return len(p), nil
}
