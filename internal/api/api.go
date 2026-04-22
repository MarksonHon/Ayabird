package api

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ayabird/internal/core"
	"ayabird/internal/loadbalance"
	"ayabird/internal/storage"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
)

// SetupRoutes sets up API routes
func SetupRoutes(router *gin.RouterGroup, manager *core.Manager, store *storage.Store, appVersion string) {
	setupRouter := router.Group("/setup")
	{
		setupRouter.GET("/status", func(c *gin.Context) {
			hasAdmin, err := store.HasAdmin()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"initialized": hasAdmin,
			})
		})

		setupRouter.POST("/register", func(c *gin.Context) {
			var req struct {
				Username string `json:"username" binding:"required"`
				Password string `json:"password" binding:"required"`
			}

			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			hasAdmin, err := store.HasAdmin()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			if hasAdmin {
				c.JSON(http.StatusConflict, gin.H{"error": "administrator already initialized"})
				return
			}

			username := strings.TrimSpace(req.Username)
			if username == "" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "username can not be empty"})
				return
			}
			if len(req.Password) < 6 {
				c.JSON(http.StatusBadRequest, gin.H{"error": "password must be at least 6 characters"})
				return
			}

			hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			if err := store.CreateAdmin(username, string(hash)); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{"message": "administrator registered"})
		})
	}

	// Core status
	router.GET("/status", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"running": manager.IsRunning(),
		})
	})

	// Start core
	router.POST("/start", func(c *gin.Context) {
		if err := manager.Start(); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "core started"})
	})

	// Stop core
	router.POST("/stop", func(c *gin.Context) {
		if err := manager.Stop(); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "core stopped"})
	})

	// Settings routes
	router.GET("/settings", func(c *gin.Context) {
		settings, err := store.ListSettings()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		payload := gin.H{
			"web_dir":        "web/dist",
			"lb_strategy":    string(loadbalance.RoundRobin),
			"core_binary":    "",
			"log_level":      "info",
			"active_node_id": "0",
		}
		for key, value := range settings {
			if strings.TrimSpace(value) != "" {
				payload[key] = value
			}
		}

		c.JSON(http.StatusOK, payload)
	})

	router.PUT("/settings", func(c *gin.Context) {
		var req struct {
			WebDir     string `json:"web_dir"`
			LbStrategy string `json:"lb_strategy"`
			CoreBinary string `json:"core_binary"`
			LogLevel   string `json:"log_level"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		updates := map[string]string{}

		if value := strings.TrimSpace(req.WebDir); value != "" {
			updates["web_dir"] = value
		}
		if value := strings.TrimSpace(req.CoreBinary); value != "" {
			updates["core_binary"] = value
		}
		if value := strings.TrimSpace(req.LbStrategy); value != "" {
			switch loadbalance.Strategy(value) {
			case loadbalance.RoundRobin, loadbalance.Random, loadbalance.LeastLoad:
				updates["lb_strategy"] = value
				manager.SetStrategy(loadbalance.Strategy(value))
			default:
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid lb_strategy"})
				return
			}
		}
		if value := strings.TrimSpace(strings.ToLower(req.LogLevel)); value != "" {
			level, parseErr := log.ParseLevel(value)
			if parseErr != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid log_level"})
				return
			}
			log.SetLevel(level)
			updates["log_level"] = value
		}

		if len(updates) == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "no settings provided"})
			return
		}

		for key, value := range updates {
			if err := store.UpsertSetting(key, value); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
		}

		c.JSON(http.StatusOK, gin.H{"message": "settings updated", "settings": updates})
	})

	// Subscription routes
	subRouter := router.Group("/subscriptions")
	{
		// List subscriptions
		subRouter.GET("", func(c *gin.Context) {
			subs := manager.GetSubscriptionManager().GetSubscriptions()
			c.JSON(http.StatusOK, subs)
		})

		// Add subscription
		subRouter.POST("", func(c *gin.Context) {
			var req struct {
				Name string `json:"name" binding:"required"`
				URL  string `json:"url" binding:"required"`
				Type string `json:"type" binding:"required"`
			}

			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			if req.Type != "v2rayN" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "only v2rayN subscription is supported"})
				return
			}

			if _, err := store.UpsertSubscription(req.Name, req.URL, req.Type, true); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			if err := manager.AddSubscription(req.Name, req.URL, req.Type); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{"message": "subscription added"})
		})

		// Update subscription
		subRouter.POST("/:name/update", func(c *gin.Context) {
			name := c.Param("name")
			if err := manager.UpdateSubscription(name); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			subID, err := store.GetSubscriptionIDByName(name)
			if err == nil {
				if sub, found := manager.GetSubscription(name); found {
					_ = store.ReplaceNodes(subID, sub.Nodes)
					_ = store.SetSubscriptionUpdatedAt(name, sub.UpdatedAt)
				}
			}

			c.JSON(http.StatusOK, gin.H{"message": "subscription updated"})
		})
	}

	// Load balance routes
	lbRouter := router.Group("/loadbalance")
	{
		// Get load balance status
		lbRouter.GET("/status", func(c *gin.Context) {
			lb := manager.GetLoadBalancer()
			c.JSON(http.StatusOK, gin.H{
				"strategy": lb.GetStrategy(),
				"nodes":    len(lb.GetNodes()),
				"stats":    lb.GetLoadStats(),
			})
		})

		// Set load balance strategy
		lbRouter.POST("/strategy", func(c *gin.Context) {
			var req struct {
				Strategy string `json:"strategy" binding:"required"`
			}

			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			manager.SetStrategy(loadbalance.Strategy(req.Strategy))
			_ = store.UpsertSetting("lb_strategy", req.Strategy)
			c.JSON(http.StatusOK, gin.H{"message": "strategy updated"})
		})

		// Get current node
		lbRouter.GET("/node", func(c *gin.Context) {
			node, err := manager.GetLoadBalancer().SelectNode()
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, node)
		})
	}

	// Report routes
	reportRouter := router.Group("/report")
	{
		reportRouter.GET("/config", func(c *gin.Context) {
			cfg, err := store.BuildRuntimeConfig()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, cfg)
		})

		reportRouter.GET("/nodes", func(c *gin.Context) {
			nodes, err := store.ListNodes()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, nodes)
		})

		reportRouter.GET("/subscriptions", func(c *gin.Context) {
			subscriptions, err := store.ListSubscriptions()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, subscriptions)
		})
	}

	// ── Subscription extended routes ───────────────────────────────────────────

	// Get nodes for a specific subscription
	router.GET("/subscriptions/:id/nodes", func(c *gin.Context) {
		idStr := c.Param("id")
		subID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
			return
		}
		nodes, err := store.ListNodesBySubscriptionID(subID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if nodes == nil {
			nodes = []storage.NodeRecord{}
		}
		c.JSON(http.StatusOK, nodes)
	})

	// Delete subscription
	router.DELETE("/subscriptions/:id", func(c *gin.Context) {
		idStr := c.Param("id")
		subID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
			return
		}
		// Prevent deleting the manual bucket
		rec, err := store.GetSubscriptionByID(subID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "subscription not found"})
			return
		}
		if rec.Type == "manual" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cannot delete manual subscription"})
			return
		}
		if err := store.DeleteSubscription(subID); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "deleted"})
	})

	// Update subscription remarks (name field)
	router.PATCH("/subscriptions/:id", func(c *gin.Context) {
		idStr := c.Param("id")
		subID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
			return
		}
		var req struct {
			Remarks string `json:"remarks"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := store.UpdateSubscriptionRemarks(subID, req.Remarks); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "updated"})
	})

	// ── Connection (active node) ─────────────────────────────────────────────
	router.GET("/connection", func(c *gin.Context) {
		activeID := store.GetActiveNodeID()
		if activeID == 0 {
			c.JSON(http.StatusOK, gin.H{"connected": false, "node": nil})
			return
		}
		node, err := store.GetNodeByID(activeID)
		if err != nil {
			c.JSON(http.StatusOK, gin.H{"connected": false, "node": nil})
			return
		}
		c.JSON(http.StatusOK, gin.H{"connected": true, "node": node})
	})

	// ── Latency test ─────────────────────────────────────────────────────────
	// POST /api/latency  body: { "node_id": 1 }
	// Returns TCP connection latency in milliseconds (-1 = unreachable).
	router.POST("/latency", func(c *gin.Context) {
		var req struct {
			NodeID int64 `json:"node_id" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		node, err := store.GetNodeByID(req.NodeID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "node not found"})
			return
		}
		latency := tcpPing(node.Server, node.Port)
		c.JSON(http.StatusOK, gin.H{"node_id": req.NodeID, "latency_ms": latency})
	})

	// Register v2rayA-compatible compatibility routes.
	setupCompatExtras(router, manager, store, appVersion)
}

// tcpPing measures TCP handshake latency in ms; returns -1 on failure.
func tcpPing(host string, port int) int64 {
	if host == "" || port == 0 {
		return -1
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return -1
	}
	conn.Close()
	return time.Since(start).Milliseconds()
}
