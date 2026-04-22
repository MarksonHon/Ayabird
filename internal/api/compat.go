package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"

	"ayabird/internal/core"
	"ayabird/internal/storage"
	"ayabird/internal/subscription"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
)

// jwtSecret is the signing secret for simple JWT tokens.
// In production this should be loaded from config/env.
var jwtSecret = []byte("ayabird-jwt-secret-please-change")

// v2rayA-compatible JSON response wrappers.
func success(data interface{}) gin.H {
	return gin.H{"code": "SUCCESS", "data": data}
}

func failure(msg string) gin.H {
	return gin.H{"code": "FAIL", "message": msg}
}

// generateToken creates a simple HS256 JWT with the username in the payload.
func generateToken(username string) string {
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(map[string]interface{}{
		"uname": username,
		"iss":   "ayabird",
	})
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sigData := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, jwtSecret)
	mac.Write([]byte(sigData))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return sigData + "." + sigB64
}

// verifyToken validates a HS256 JWT produced by generateToken and returns
// the username claim.  Returns ("", false) on any failure.
func verifyToken(tokenStr string) (string, bool) {
	parts := strings.Split(strings.TrimSpace(tokenStr), ".")
	if len(parts) != 3 {
		return "", false
	}
	// Re-compute HMAC over header.payload and compare with signature.
	sigData := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, jwtSecret)
	mac.Write([]byte(sigData))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return "", false
	}
	// Decode payload and extract "uname".
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return "", false
	}
	uname, _ := payload["uname"].(string)
	if uname == "" {
		return "", false
	}
	return uname, true
}

// requireAuth returns a Gin middleware that enforces JWT authentication.
// When the request has no valid token it returns HTTP 401 with the v2rayA-
// compatible body { "code": "UNAUTHORIZED", "data": { "first": <bool> } }
// where "first" == true means no admin has been created yet (→ Register modal),
// false means an admin exists but the token is absent/invalid (→ Login modal).
func requireAuth(store *storage.Store) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("Authorization")
		if _, ok := verifyToken(token); ok {
			c.Next()
			return
		}
		hasAdmin, _ := store.HasAdmin()
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"code": "UNAUTHORIZED",
			"data": gin.H{"first": !hasAdmin},
		})
	}
}

// setupCompatExtras registers all v2rayA-compatible routes.
// Must be called from SetupRoutes after the base routes are registered.
func setupCompatExtras(router *gin.RouterGroup, manager *core.Manager, store *storage.Store, appVersion string) {

	// ── Public routes (no JWT required) ──────────────────────────────────────

	// POST /account — first-time admin registration.
	// Blocked if an admin already exists.
	router.POST("/account", func(c *gin.Context) {
		hasAdmin, err := store.HasAdmin()
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		if hasAdmin {
			c.JSON(http.StatusBadRequest, failure("administrator already exists"))
			return
		}
		var req struct {
			Username string `json:"username" binding:"required"`
			Password string `json:"password" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if req.Username == "" {
			c.JSON(http.StatusBadRequest, failure("username cannot be empty"))
			return
		}
		if len(req.Password) < 6 {
			c.JSON(http.StatusBadRequest, failure("password must be at least 6 characters"))
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		if err := store.CreateAdmin(req.Username, string(hash)); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{"token": generateToken(req.Username)}))
	})

	// POST /login — authenticate and return a JWT token.
	router.POST("/login", func(c *gin.Context) {
		var req struct {
			Username string `json:"username" binding:"required"`
			Password string `json:"password" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		hash, err := store.GetAdminPasswordHash(req.Username)
		if err != nil {
			c.JSON(http.StatusUnauthorized, failure("invalid credentials"))
			return
		}
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
			c.JSON(http.StatusUnauthorized, failure("invalid credentials"))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{"token": generateToken(req.Username)}))
	})

	// ── Protected routes: all remaining routes require a valid JWT ────────────
	protected := router.Group("")
	protected.Use(requireAuth(store))

	// ── Version (v2rayA-compatible format) ───────────────────────────────────
	protected.GET("/version", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"version":          appVersion,
			"name":             "Ayabird",
			"dockerMode":       false,
			"foundNew":         false,
			"v5":               true,
			"serviceValid":     true,
			"lite":             false,
			"loadBalanceValid": true,
			"variant":          "ayabird",
			"os":               runtime.GOOS,
			"isRoot":           false,
		}))
	})

	// ── Setting GET/PUT (v2rayA-compat, camelCase keys) ───────────────────────
	// GET /setting — return the full settings blob used by modalSetting.vue
	protected.GET("/setting", func(c *gin.Context) {
		blob := store.GetSetting("v2raya_settings")
		var data map[string]interface{}
		if blob == "" || json.Unmarshal([]byte(blob), &data) != nil {
			data = defaultV2rayaSettings()
		}
		// Fill in any keys that are absent (first run / new keys added later).
		for k, v := range defaultV2rayaSettings() {
			if _, ok := data[k]; !ok {
				data[k] = v
			}
		}
		c.JSON(http.StatusOK, success(gin.H{
			"setting":                    data,
			"subscriptionAutoUpdateTime": "0001-01-01T00:00:00Z",
			"pacAutoUpdateTime":          "0001-01-01T00:00:00Z",
		}))
	})

	// PUT /setting — persist settings and apply relevant ones immediately
	protected.PUT("/setting", func(c *gin.Context) {
		var req map[string]interface{}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		// Merge with existing to avoid wiping unset keys.
		blob := store.GetSetting("v2raya_settings")
		existing := defaultV2rayaSettings()
		if blob != "" {
			_ = json.Unmarshal([]byte(blob), &existing)
		}
		for k, v := range req {
			existing[k] = v
		}
		newBlob, _ := json.Marshal(existing)
		if err := store.UpsertSetting("v2raya_settings", string(newBlob)); err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		// Apply log level immediately.
		if ll, ok := existing["logLevel"].(string); ok && ll != "" {
			if parsed, parseErr := log.ParseLevel(ll); parseErr == nil {
				log.SetLevel(parsed)
				// Also persist under the snake_case key used by api.go / main.go.
				_ = store.UpsertSetting("log_level", ll)
			}
		}
		c.JSON(http.StatusOK, success(gin.H{}))
	})

	// ── Outbounds (stub — Ayabird uses a single proxy outbound) ──────────────
	protected.GET("/outbounds", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"outbounds": []string{"proxy"},
		}))
	})

	// ── Touch: full server/subscription list + running state ─────────────────
	protected.GET("/touch", func(c *gin.Context) {
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	// ── Touch: delete selected nodes ─────────────────────────────────────────
	protected.DELETE("/touch", func(c *gin.Context) {
		var req struct {
			Touches []struct {
				ID   int64  `json:"id"`
				Type string `json:"_type"`
			} `json:"touches"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		for _, t := range req.Touches {
			if err := store.DeleteNodeByID(t.ID); err != nil {
				log.Warnf("delete node %d: %v", t.ID, err)
			}
		}
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	// ── ayabird_core start ────────────────────────────────────────────────────
	protected.POST("/v2ray", func(c *gin.Context) {
		if err := manager.Start(); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	// ── ayabird_core stop ─────────────────────────────────────────────────────
	protected.DELETE("/v2ray", func(c *gin.Context) {
		if err := manager.Stop(); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	// ── Logger: return captured log text from byte offset ────────────────────
	protected.GET("/logger", func(c *gin.Context) {
		skip := 0
		if s := c.Query("skip"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n > 0 {
				skip = n
			}
		}
		data := globalLogBuf.Read(skip)
		if len(data) == 0 {
			c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte{})
			return
		}
		c.Data(http.StatusOK, "text/plain; charset=utf-8", data)
	})

	// ── Import (v2rayA-compatible: {url} or {urls}, returns touch data) ───────
	protected.POST("/import", func(c *gin.Context) {
		var req struct {
			URL   string      `json:"url"`
			URLs  string      `json:"urls"`
			Which interface{} `json:"which"` // non-nil when editing an existing node
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		rawURLs := req.URLs
		if rawURLs == "" {
			rawURLs = req.URL
		}
		if rawURLs == "" {
			c.JSON(http.StatusBadRequest, failure("no URLs provided"))
			return
		}

		// If editing an existing node, delete it first and clear active node if needed.
		if which, ok := req.Which.(map[string]interface{}); ok {
			if idRaw, exists := which["id"]; exists {
				var oldID int64
				switch v := idRaw.(type) {
				case float64:
					oldID = int64(v)
				case int64:
					oldID = v
				}
				if oldID > 0 {
					_ = store.DeleteNodeByID(oldID)
					if store.GetActiveNodeID() == oldID {
						_ = store.UpsertSetting("active_node_id", "0")
					}
				}
			}
		}

		manualID, err := store.EnsureManualSubscription()
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}

		var imported, failed int
		for _, line := range splitLines(rawURLs) {
			if line == "" {
				continue
			}
			node, parseErr := subscription.ParseShareURL(line)
			if parseErr != nil {
				failed++
				continue
			}
			if _, addErr := store.AddNode(manualID, node.Name, node.Type, node.Server, node.Port, node.Protocol, node.Config); addErr != nil {
				failed++
				continue
			}
			imported++
		}

		if imported == 0 && failed > 0 {
			c.JSON(http.StatusBadRequest, failure("failed to parse all provided URLs"))
			return
		}

		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":    touch,
			"running":  manager.IsRunning(),
			"imported": imported,
			"failed":   failed,
		}))
	})

	// ── Connection: connect/disconnect active node (v2rayA-compatible) ────────
	protected.POST("/connection", func(c *gin.Context) {
		var req struct {
			ID       int64  `json:"id"`
			NodeID   int64  `json:"node_id"` // backward compat
			Type     string `json:"_type"`
			Sub      int    `json:"sub"`
			Outbound string `json:"outbound"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		nodeID := req.ID
		if nodeID == 0 {
			nodeID = req.NodeID
		}
		if nodeID == 0 {
			_ = store.UpsertSetting("active_node_id", "0")
		} else {
			if _, err := store.GetNodeByID(nodeID); err != nil {
				c.JSON(http.StatusNotFound, failure("node not found"))
				return
			}
			if err := store.SetActiveNodeID(nodeID); err != nil {
				c.JSON(http.StatusInternalServerError, failure(err.Error()))
				return
			}
		}
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	protected.DELETE("/connection", func(c *gin.Context) {
		_ = store.UpsertSetting("active_node_id", "0")
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	// ── Subscription: update (PUT) or rename (PATCH) ──────────────────────────
	protected.PUT("/subscription", func(c *gin.Context) {
		var req struct {
			ID   int64  `json:"id"`
			Type string `json:"_type"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		sub, err := store.GetSubscriptionByID(req.ID)
		if err != nil {
			c.JSON(http.StatusNotFound, failure("subscription not found"))
			return
		}
		if err := manager.UpdateSubscription(sub.Name); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		if updated, found := manager.GetSubscription(sub.Name); found {
			_ = store.ReplaceNodes(req.ID, updated.Nodes)
			_ = store.SetSubscriptionUpdatedAt(sub.Name, updated.UpdatedAt)
		}
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	protected.PATCH("/subscription", func(c *gin.Context) {
		var req struct {
			Subscription struct {
				ID      int64  `json:"id"`
				Address string `json:"address"`
				Remarks string `json:"remarks"`
			} `json:"subscription"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		if req.Subscription.Remarks != "" {
			if err := store.UpdateSubscriptionRemarks(req.Subscription.ID, req.Subscription.Remarks); err != nil {
				c.JSON(http.StatusInternalServerError, failure(err.Error()))
				return
			}
		}
		touch, err := buildTouchData(store, manager)
		if err != nil {
			c.JSON(http.StatusInternalServerError, failure(err.Error()))
			return
		}
		c.JSON(http.StatusOK, success(gin.H{
			"touch":   touch,
			"running": manager.IsRunning(),
		}))
	})

	// ── Ping / HTTP latency (v2rayA-compatible bulk latency) ─────────────────
	// Frontend sends: GET /pingLatency?whiches=[{id,_type,sub},...] (stringified JSON)
	// Response: { whiches: [{id,_type,sub,pingLatency},...] }
	protected.GET("/pingLatency", func(c *gin.Context) {
		bulkLatencyHandler(c, store)
	})
	protected.GET("/httpLatency", func(c *gin.Context) {
		bulkLatencyHandler(c, store)
	})

	// ── Sharing address (stub) ────────────────────────────────────────────────
	protected.GET("/sharingAddress", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"sharingAddress": "",
		}))
	})

	// ── networkInterfaces (for TUN bypass) ───────────────────────────────────
	protected.GET("/networkInterfaces", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"interfaces": []interface{}{},
		}))
	})

	// ── Outbound management (stubs) ───────────────────────────────────────────
	protected.GET("/outbound", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"outbounds": []string{"proxy"},
		}))
	})
	protected.POST("/outbound", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"outbounds": []string{"proxy"},
		}))
	})
	protected.DELETE("/outbound", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{
			"outbounds": []string{"proxy"},
		}))
	})

	// ── DNS rules (stub) ──────────────────────────────────────────────────────
	protected.GET("/dnsRules", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"dnsRules": []interface{}{}}))
	})
	protected.PUT("/dnsRules", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{}))
	})

	// ── Domains excluded (stub) ───────────────────────────────────────────────
	protected.GET("/domainsExcluded", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"domainsExcluded": ""}))
	})
	protected.PUT("/domainsExcluded", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{}))
	})

	// ── RoutingA (stub) ───────────────────────────────────────────────────────
	protected.GET("/routingA", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"routingA": ""}))
	})
	protected.PUT("/routingA", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{}))
	})

	// ── Custom PAC / site dat files (stubs) ───────────────────────────────────
	protected.GET("/customPac", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"customPac": ""}))
	})
	protected.PUT("/customPac", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{}))
	})
	protected.GET("/siteDatFiles", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"files": []interface{}{}}))
	})

	// ── Tproxy white IP groups (stub) ─────────────────────────────────────────
	protected.GET("/tproxyWhiteIpGroups", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"tproxyWhiteIpGroups": []interface{}{}}))
	})
	protected.PUT("/tproxyWhiteIpGroups", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{}))
	})

	// ── Ports ────────────────────────────────────────────────────────────────
	protected.GET("/ports", func(c *gin.Context) {
		settings, _ := store.ListSettings()
		portNoSplit := "6430"
		portSplit := "6431"
		if v := settings["port_socks5"]; v != "" {
			portNoSplit = v
		}
		if v := settings["port_http"]; v != "" {
			portSplit = v
		}
		c.JSON(http.StatusOK, success(gin.H{
			"ports": gin.H{
				"socks5":      portNoSplit,
				"http":        portNoSplit,
				"httpWithPac": portSplit,
			},
		}))
	})
	protected.PUT("/ports", func(c *gin.Context) {
		var req struct {
			Socks5      int `json:"socks5"`
			HttpWithPac int `json:"httpWithPac"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, failure(err.Error()))
			return
		}
		if req.Socks5 > 0 {
			_ = store.UpsertSetting("port_socks5", strconv.Itoa(req.Socks5))
		}
		if req.HttpWithPac > 0 {
			_ = store.UpsertSetting("port_http", strconv.Itoa(req.HttpWithPac))
		}
		c.JSON(http.StatusOK, success(gin.H{}))
	})

	// ── Port whitelist (stub) ─────────────────────────────────────────────────
	protected.GET("/portWhiteList", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{"portWhiteList": ""}))
	})
	protected.PUT("/portWhiteList", func(c *gin.Context) {
		c.JSON(http.StatusOK, success(gin.H{}))
	})
}

// bulkLatencyHandler handles GET /pingLatency and GET /httpLatency.
// Frontend sends: GET ?whiches=[{"id":1,"_type":"server","sub":0},...]
// Response: { whiches: [{...original fields, pingLatency: "123ms"},...] }
func bulkLatencyHandler(c *gin.Context, store *storage.Store) {
	whichesStr := c.Query("whiches")
	if whichesStr == "" {
		c.JSON(http.StatusOK, success(gin.H{"whiches": []interface{}{}}))
		return
	}

	var whiches []map[string]interface{}
	if err := json.Unmarshal([]byte(whichesStr), &whiches); err != nil {
		c.JSON(http.StatusBadRequest, failure("invalid whiches parameter: "+err.Error()))
		return
	}

	for _, w := range whiches {
		var nodeID int64
		if idRaw, ok := w["id"]; ok {
			switch v := idRaw.(type) {
			case float64:
				nodeID = int64(v)
			case int64:
				nodeID = v
			}
		}
		node, err := store.GetNodeByID(nodeID)
		var latencyStr string
		if err != nil {
			latencyStr = "N/A"
		} else {
			ms := tcpPing(node.Server, node.Port)
			if ms < 0 {
				latencyStr = "timeout"
			} else {
				latencyStr = fmt.Sprintf("%dms", ms)
			}
		}
		w["pingLatency"] = latencyStr
	}

	// convert back to []interface{} for JSON
	result := make([]interface{}, len(whiches))
	for i, w := range whiches {
		result[i] = w
	}
	c.JSON(http.StatusOK, success(gin.H{"whiches": result}))
}

func splitLines(s string) []string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, "\r")
	}
	return lines
}

// defaultV2rayaSettings returns the factory-default settings map that mirrors
// modalSetting.vue's data() object.  All keys are in camelCase.
func defaultV2rayaSettings() map[string]interface{} {
	return map[string]interface{}{
		"transparent":                        "close",
		"transparentType":                    "tun",
		"pacMode":                            "whitelist",
		"tcpFastOpen":                        "default",
		"logLevel":                           "info",
		"inboundSniffing":                    "no",
		"muxOn":                              "no",
		"mux":                                "8",
		"ipforward":                          false,
		"portSharing":                        false,
		"routeOnly":                          false,
		"tproxyExcludedInterfaces":           "",
		"tunAutoRoute":                       true,
		"tunBypassInterfaces":                "",
		"tunRouteShellType":                  "",
		"tunRouteShellPath":                  "",
		"tunSetupScript":                     "",
		"tunTeardownScript":                  "",
		"tunProcessBackend":                  "",
		"proxyModeWhenSubscribe":             "direct",
		"pacAutoUpdateMode":                  "none",
		"pacAutoUpdateIntervalHour":          0,
		"subscriptionAutoUpdateMode":         "none",
		"subscriptionAutoUpdateIntervalHour": 0,
	}
}
