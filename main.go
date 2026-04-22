package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"ayabird/internal/api"
	"ayabird/internal/core"
	"ayabird/internal/loadbalance"
	"ayabird/internal/storage"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
)

var (
	version = "dev"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	log.SetFormatter(&log.TextFormatter{
		FullTimestamp: true,
	})
	log.SetLevel(log.InfoLevel)
	api.RegisterLogHook()

	command := os.Args[1]
	args := os.Args[2:]

	switch command {
	case "run":
		if err := runCommand(args); err != nil {
			log.Fatalf("run failed: %v", err)
		}
		os.Exit(0) // explicit 0 so PowerShell/Ctrl+C doesn't report exit code 1
	case "report":
		if err := reportCommand(args, os.Stdout); err != nil {
			log.Fatalf("report failed: %v", err)
		}
	case "version":
		versionCommand()
	default:
		printUsage()
		os.Exit(2)
	}
}

func runCommand(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	dbPath := fs.String("db", filepath.Join("data", "ayabird.db"), "sqlite database path")
	listenHost := fs.String("listen-host", "0.0.0.0", "listen host")
	listenPort := fs.Int("listen-port", 6420, "listen port")
	webDir := fs.String("web-dir", "web/dist", "web static files directory")
	noWeb := fs.Bool("no-web", false, "disable static web frontend")
	strategy := fs.String("lb-strategy", string(loadbalance.RoundRobin), "load balance strategy: roundrobin|random|leastload")
	coreBinary := fs.String("core-binary", defaultCoreBinaryPath(), "ayabird core binary path")
	resetPassword := fs.Bool("reset-password", false, "reset admin password and exit")
	resetUser := fs.String("reset-user", "admin", "admin username for password reset")
	if err := fs.Parse(args); err != nil {
		return err
	}

	store, err := storage.Open(*dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	if *resetPassword {
		return resetPasswordInteractive(store, *resetUser)
	}

	hasAdmin, err := store.HasAdmin()
	if err != nil {
		return err
	}
	if !hasAdmin {
		log.Warn("No administrator account found. Please open web panel to complete first-time setup.")
	}

	// Ensure the built-in manual-node subscription bucket exists.
	if _, err := store.EnsureManualSubscription(); err != nil {
		log.Warnf("Could not ensure manual subscription: %v", err)
	}

	settings, err := store.ListSettings()
	if err != nil {
		return err
	}

	listenHostValue := strings.TrimSpace(*listenHost)
	listenPortValue := *listenPort

	webDirValue := strings.TrimSpace(settings["web_dir"])
	if webDirValue == "" {
		webDirValue = strings.TrimSpace(*webDir)
		if err := store.UpsertSetting("web_dir", webDirValue); err != nil {
			return err
		}
	}

	lbStrategyValue := strings.TrimSpace(settings["lb_strategy"])
	if lbStrategyValue == "" {
		lbStrategyValue = strings.TrimSpace(*strategy)
		if err := store.UpsertSetting("lb_strategy", lbStrategyValue); err != nil {
			return err
		}
	}
	if lbStrategyValue != string(loadbalance.RoundRobin) && lbStrategyValue != string(loadbalance.Random) && lbStrategyValue != string(loadbalance.LeastLoad) {
		lbStrategyValue = string(loadbalance.RoundRobin)
		if err := store.UpsertSetting("lb_strategy", lbStrategyValue); err != nil {
			return err
		}
	}

	coreBinaryValue := strings.TrimSpace(settings["core_binary"])
	if coreBinaryValue == "" {
		coreBinaryValue = strings.TrimSpace(*coreBinary)
		if err := store.UpsertSetting("core_binary", coreBinaryValue); err != nil {
			return err
		}
	}

	logLevelValue := strings.ToLower(strings.TrimSpace(settings["log_level"]))
	if logLevelValue == "" {
		logLevelValue = "info"
		if err := store.UpsertSetting("log_level", logLevelValue); err != nil {
			return err
		}
	}
	if level, parseErr := log.ParseLevel(logLevelValue); parseErr == nil {
		log.SetLevel(level)
	} else {
		log.SetLevel(log.InfoLevel)
	}

	manager := core.NewManager(loadbalance.Strategy(lbStrategyValue), coreBinaryValue)
	manager.SetStore(store)
	manager.SetConfigPath(filepath.Join(filepath.Dir(*dbPath), "ayabird-core.json"))

	subs, err := store.ListSubscriptions()
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if !sub.Enable {
			continue
		}
		if err := manager.AddSubscription(sub.Name, sub.URL, sub.Type); err != nil {
			log.Warnf("load subscription %s failed: %v", sub.Name, err)
		}
	}

	if err := manager.Initialize(); err != nil {
		return err
	}

	gin.SetMode(gin.ReleaseMode)
	router := gin.Default()
	api.SetupRoutes(router.Group("/api"), manager, store, version)

	if !*noWeb {
		router.Static("/assets", filepath.ToSlash(filepath.Join(*webDir, "assets")))
		router.Static("/static", filepath.ToSlash(filepath.Join(*webDir, "static")))
		router.StaticFile("/favicon.ico", filepath.ToSlash(filepath.Join(*webDir, "favicon.ico")))
		router.StaticFile("/", filepath.ToSlash(filepath.Join(*webDir, "index.html")))
		router.NoRoute(func(c *gin.Context) {
			c.File(filepath.ToSlash(filepath.Join(*webDir, "index.html")))
		})
	}

	listenAddr := fmt.Sprintf("%s:%d", listenHostValue, listenPortValue)
	srv := &http.Server{
		Addr:    listenAddr,
		Handler: router,
	}

	go func() {
		log.Infof("Server listening on http://%s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Failed to start server: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Info("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := manager.Stop(); err != nil {
		log.Errorf("Core shutdown error: %v", err)
	}

	if err := srv.Shutdown(ctx); err != nil {
		log.Errorf("Server shutdown error: %v", err)
	}

	log.Info("Server exited")
	return nil
}

func reportCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	dbPath := fs.String("db", filepath.Join("data", "ayabird.db"), "sqlite database path")
	jsonConfig := fs.Bool("json-config", false, "print current runtime JSON config")
	nodes := fs.Bool("nodes", false, "print node list")
	subscriptions := fs.Bool("subscriptions", false, "print subscriptions")
	users := fs.Bool("users", false, "print admin users")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*jsonConfig && !*nodes && !*subscriptions && !*users {
		*jsonConfig = true
		*nodes = true
		*subscriptions = true
	}

	store, err := storage.Open(*dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")

	if *jsonConfig {
		cfg, err := store.BuildRuntimeConfig()
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, "=== runtime_config ==="); err != nil {
			return err
		}
		if err := encoder.Encode(cfg); err != nil {
			return err
		}
	}

	if *subscriptions {
		recs, err := store.ListSubscriptions()
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, "=== subscriptions ==="); err != nil {
			return err
		}
		if err := encoder.Encode(recs); err != nil {
			return err
		}
	}

	if *nodes {
		nodeRecs, err := store.ListNodes()
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, "=== nodes ==="); err != nil {
			return err
		}
		if err := encoder.Encode(nodeRecs); err != nil {
			return err
		}
	}

	if *users {
		adminUsers, err := store.ListAdmins()
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, "=== users ==="); err != nil {
			return err
		}
		if err := encoder.Encode(adminUsers); err != nil {
			return err
		}
	}

	return nil
}

func versionCommand() {
	fmt.Printf("Ayabird %s\n", version)
	corePath := defaultCoreBinaryPath()
	out, err := coreVersionOutput(corePath)
	if err != nil {
		fmt.Printf("Core: not available (%v)\n", err)
		return
	}
	fmt.Printf("Core binary: %s\n", corePath)
	fmt.Println(strings.TrimSpace(out))
}

func coreVersionOutput(path string) (string, error) {
	if _, err := os.Stat(path); err != nil {
		return "", err
	}
	cmd := execCommand(path, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

var execCommand = func(name string, arg ...string) *exec.Cmd {
	return exec.Command(name, arg...)
}

func defaultCoreBinaryPath() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return filepath.Join("dist", "ayabird_core"+ext)
}

func resetPasswordInteractive(store *storage.Store, username string) error {
	reader := bufio.NewReader(os.Stdin)
	password, err := promptPassword(reader, "New password")
	if err != nil {
		return err
	}
	confirm, err := promptPassword(reader, "Confirm password")
	if err != nil {
		return err
	}
	if password != confirm {
		return fmt.Errorf("passwords do not match")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	if err := store.UpdateAdminPassword(username, string(hash)); err != nil {
		return err
	}

	fmt.Printf("Password reset for user %s completed.\n", username)
	return nil
}

func promptPassword(reader *bufio.Reader, label string) (string, error) {
	for {
		fmt.Printf("%s: ", label)
		text, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		text = strings.TrimSpace(text)
		if text != "" {
			return text, nil
		}
		fmt.Println("Password can not be empty.")
	}
}

func printUsage() {
	fmt.Println("Ayabird commands:")
	fmt.Println("  run      Run service and web/API server")
	fmt.Println("  report   Print runtime reports from SQLite")
	fmt.Println("  version  Print version information")
	fmt.Println("")
	fmt.Println("Run examples:")
	fmt.Println("  ayabird run --listen-host 0.0.0.0 --listen-port 6420")
	fmt.Println("  ayabird run --reset-password --reset-user admin")
	fmt.Println("")
	fmt.Println("Report examples:")
	fmt.Println("  ayabird report --json-config --nodes")
	fmt.Println("  ayabird report --subscriptions --users")
}
