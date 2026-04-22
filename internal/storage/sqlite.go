package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"ayabird/internal/subscription"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type SubscriptionRecord struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Type      string    `json:"type"`
	Enable    bool      `json:"enable"`
	UpdatedAt time.Time `json:"updated_at"`
}

type NodeRecord struct {
	ID               int64                  `json:"id"`
	SubscriptionID   int64                  `json:"subscription_id"`
	SubscriptionName string                 `json:"subscription_name"`
	Name             string                 `json:"name"`
	Type             string                 `json:"type"`
	Server           string                 `json:"server"`
	Port             int                    `json:"port"`
	Protocol         string                 `json:"protocol"`
	Config           map[string]interface{} `json:"config"`
	UpdatedAt        time.Time              `json:"updated_at"`
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	s := &Store{db: db}
	if err := s.initSchema(); err != nil {
		db.Close()
		return nil, err
	}

	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) initSchema() error {
	schema := []string{
		`CREATE TABLE IF NOT EXISTS admins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS subscriptions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL UNIQUE,
			url TEXT NOT NULL,
			type TEXT NOT NULL,
			enable INTEGER NOT NULL DEFAULT 1,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			subscription_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			type TEXT NOT NULL,
			server TEXT,
			port INTEGER,
			protocol TEXT,
			config_json TEXT,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(subscription_id) REFERENCES subscriptions(id)
		);`,
	}

	for _, stmt := range schema {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}

	return nil
}

func (s *Store) HasAdmin() (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM admins`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) CreateAdmin(username, passwordHash string) error {
	_, err := s.db.Exec(`INSERT INTO admins(username, password_hash) VALUES(?, ?)`, username, passwordHash)
	return err
}

func (s *Store) UpdateAdminPassword(username, passwordHash string) error {
	result, err := s.db.Exec(`UPDATE admins SET password_hash = ? WHERE username = ?`, passwordHash, username)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("admin user %s not found", username)
	}
	return nil
}

func (s *Store) ListAdmins() ([]string, error) {
	rows, err := s.db.Query(`SELECT username FROM admins ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []string
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, err
		}
		users = append(users, username)
	}
	return users, rows.Err()
}

func (s *Store) UpsertSetting(key, value string) error {
	_, err := s.db.Exec(`
		INSERT INTO settings(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, value)
	return err
}

func (s *Store) ListSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	settings := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		settings[key] = value
	}
	return settings, rows.Err()
}

func (s *Store) UpsertSubscription(name, url, subType string, enable bool) (int64, error) {
	enableInt := 0
	if enable {
		enableInt = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO subscriptions(name, url, type, enable) VALUES(?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			url = excluded.url,
			type = excluded.type,
			enable = excluded.enable,
			updated_at = CURRENT_TIMESTAMP
	`, name, url, subType, enableInt)
	if err != nil {
		return 0, err
	}

	return s.GetSubscriptionIDByName(name)
}

func (s *Store) GetSubscriptionIDByName(name string) (int64, error) {
	var id int64
	if err := s.db.QueryRow(`SELECT id FROM subscriptions WHERE name = ?`, name).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) SetSubscriptionUpdatedAt(name string, updatedAt time.Time) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET updated_at = ? WHERE name = ?`, updatedAt, name)
	return err
}

func (s *Store) ListSubscriptions() ([]SubscriptionRecord, error) {
	rows, err := s.db.Query(`SELECT id, name, url, type, enable, updated_at FROM subscriptions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var recs []SubscriptionRecord
	for rows.Next() {
		var rec SubscriptionRecord
		var enableInt int
		if err := rows.Scan(&rec.ID, &rec.Name, &rec.URL, &rec.Type, &enableInt, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		rec.Enable = enableInt == 1
		recs = append(recs, rec)
	}

	return recs, rows.Err()
}

func (s *Store) ReplaceNodes(subscriptionID int64, nodes []subscription.Node) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()

	if _, err = tx.Exec(`DELETE FROM nodes WHERE subscription_id = ?`, subscriptionID); err != nil {
		return err
	}

	for _, node := range nodes {
		configJSON, marshalErr := json.Marshal(node.Config)
		if marshalErr != nil {
			return marshalErr
		}

		if _, err = tx.Exec(
			`INSERT INTO nodes(subscription_id, name, type, server, port, protocol, config_json, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
			subscriptionID,
			node.Name,
			node.Type,
			node.Server,
			node.Port,
			node.Protocol,
			string(configJSON),
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (s *Store) ListNodes() ([]NodeRecord, error) {
	rows, err := s.db.Query(`
		SELECT
			n.id,
			n.subscription_id,
			s.name,
			n.name,
			n.type,
			COALESCE(n.server, ''),
			COALESCE(n.port, 0),
			COALESCE(n.protocol, ''),
			COALESCE(n.config_json, '{}'),
			n.updated_at
		FROM nodes n
		INNER JOIN subscriptions s ON s.id = n.subscription_id
		ORDER BY n.id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var recs []NodeRecord
	for rows.Next() {
		var rec NodeRecord
		var rawConfig string
		if err := rows.Scan(
			&rec.ID,
			&rec.SubscriptionID,
			&rec.SubscriptionName,
			&rec.Name,
			&rec.Type,
			&rec.Server,
			&rec.Port,
			&rec.Protocol,
			&rawConfig,
			&rec.UpdatedAt,
		); err != nil {
			return nil, err
		}

		rec.Config = map[string]interface{}{}
		_ = json.Unmarshal([]byte(rawConfig), &rec.Config)
		recs = append(recs, rec)
	}

	return recs, rows.Err()
}

// ListNodesBySubscriptionID returns nodes for a given subscription id.
func (s *Store) ListNodesBySubscriptionID(subID int64) ([]NodeRecord, error) {
	rows, err := s.db.Query(`
		SELECT
			n.id, n.subscription_id, s.name,
			n.name, n.type,
			COALESCE(n.server, ''), COALESCE(n.port, 0),
			COALESCE(n.protocol, ''), COALESCE(n.config_json, '{}'),
			n.updated_at
		FROM nodes n
		INNER JOIN subscriptions s ON s.id = n.subscription_id
		WHERE n.subscription_id = ?
		ORDER BY n.id
	`, subID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var recs []NodeRecord
	for rows.Next() {
		var rec NodeRecord
		var rawConfig string
		if err := rows.Scan(
			&rec.ID, &rec.SubscriptionID, &rec.SubscriptionName,
			&rec.Name, &rec.Type, &rec.Server, &rec.Port,
			&rec.Protocol, &rawConfig, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		rec.Config = map[string]interface{}{}
		_ = json.Unmarshal([]byte(rawConfig), &rec.Config)
		recs = append(recs, rec)
	}
	return recs, rows.Err()
}

// GetSubscriptionByID returns a single subscription by ID.
func (s *Store) GetSubscriptionByID(id int64) (*SubscriptionRecord, error) {
	var rec SubscriptionRecord
	var enableInt int
	err := s.db.QueryRow(`SELECT id, name, url, type, enable, updated_at FROM subscriptions WHERE id = ?`, id).
		Scan(&rec.ID, &rec.Name, &rec.URL, &rec.Type, &enableInt, &rec.UpdatedAt)
	if err != nil {
		return nil, err
	}
	rec.Enable = enableInt == 1
	return &rec, nil
}

// DeleteSubscription deletes a subscription and all its nodes.
func (s *Store) DeleteSubscription(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	if _, err = tx.Exec(`DELETE FROM nodes WHERE subscription_id = ?`, id); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM subscriptions WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateSubscriptionRemarks renames a subscription (name is the human remarks).
func (s *Store) UpdateSubscriptionRemarks(id int64, remarks string) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET name = ? WHERE id = ?`, remarks, id)
	return err
}

// EnsureManualSubscription creates the built-in "manual" subscription if absent.
func (s *Store) EnsureManualSubscription() (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM subscriptions WHERE type = 'manual' LIMIT 1`).Scan(&id)
	if err == nil {
		return id, nil
	}
	// not found – create it
	return s.UpsertSubscription("手动节点", "__manual__", "manual", true)
}

// AddNode inserts a single node under a subscription.
func (s *Store) AddNode(subID int64, name, nodeType, server string, port int, protocol string, config map[string]interface{}) (int64, error) {
	configJSON, err := json.Marshal(config)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(
		`INSERT INTO nodes(subscription_id, name, type, server, port, protocol, config_json, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
		subID, name, nodeType, server, port, protocol, string(configJSON),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetActiveSetting stores active node id as setting "active_node_id".
func (s *Store) SetActiveNodeID(nodeID int64) error {
	return s.UpsertSetting("active_node_id", fmt.Sprintf("%d", nodeID))
}

// GetActiveNodeID returns the active node id, or 0 if not set.
func (s *Store) GetActiveNodeID() int64 {
	var raw string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'active_node_id'`).Scan(&raw); err != nil {
		return 0
	}
	id, _ := strconv.ParseInt(raw, 10, 64)
	return id
}

// GetNodeByID returns a single node record.
func (s *Store) GetNodeByID(id int64) (*NodeRecord, error) {
	var rec NodeRecord
	var rawConfig string
	err := s.db.QueryRow(`
		SELECT n.id, n.subscription_id, s.name, n.name, n.type,
		       COALESCE(n.server,''), COALESCE(n.port,0),
		       COALESCE(n.protocol,''), COALESCE(n.config_json,'{}'), n.updated_at
		FROM nodes n INNER JOIN subscriptions s ON s.id = n.subscription_id
		WHERE n.id = ?`, id).
		Scan(&rec.ID, &rec.SubscriptionID, &rec.SubscriptionName,
			&rec.Name, &rec.Type, &rec.Server, &rec.Port,
			&rec.Protocol, &rawConfig, &rec.UpdatedAt)
	if err != nil {
		return nil, err
	}
	rec.Config = map[string]interface{}{}
	_ = json.Unmarshal([]byte(rawConfig), &rec.Config)
	return &rec, nil
}

// DeleteNodeByID removes a single node by its primary key.
func (s *Store) DeleteNodeByID(id int64) error {
	_, err := s.db.Exec(`DELETE FROM nodes WHERE id = ?`, id)
	return err
}

// GetAdminPasswordHash returns the bcrypt password hash for the given username.
func (s *Store) GetAdminPasswordHash(username string) (string, error) {
	var hash string
	err := s.db.QueryRow(`SELECT password_hash FROM admins WHERE username = ?`, username).Scan(&hash)
	return hash, err
}

// GetSetting returns the value of a single setting key, or "" if not found.
func (s *Store) GetSetting(key string) string {
	var value string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	return value
}

func (s *Store) BuildRuntimeConfig() (map[string]interface{}, error) {
	settings, err := s.ListSettings()
	if err != nil {
		return nil, err
	}

	subs, err := s.ListSubscriptions()
	if err != nil {
		return nil, err
	}

	strategy := settings["lb_strategy"]
	if strategy == "" {
		strategy = "roundrobin"
	}

	config := map[string]interface{}{
		"app": map[string]interface{}{
			"name":        "Ayabird",
			"version":     "dev",
			"database":    "sqlite",
			"generated":   time.Now().Format(time.RFC3339),
			"core_binary": settings["core_binary"],
			"log_level":   settings["log_level"],
		},
		"server": map[string]interface{}{
			"web_dir": settings["web_dir"],
		},
		"load_balance": map[string]interface{}{
			"strategy": strategy,
		},
		"subscriptions": subs,
	}

	return config, nil
}
