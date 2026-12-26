// Command agy-muse-mcp runs the two-way Streamable HTTP MCP bridge between Muse and Antigravity.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/mcp"
	"agy-muse-mcp/internal/store"
)

const defaultConfigPath = "/etc/agy-muse-mcp/config.json"

func main() {
	config.SetSecureUmask()
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "serve":
		err = cmdServe(args)
	case "init":
		err = cmdInit(args)
	case "token":
		err = cmdToken(args)
	case "approve":
		err = cmdApprove(args)
	case "audit":
		err = cmdAudit(args)
	case "version", "-v", "--version":
		fmt.Printf("agy-muse-mcp %s\n", config.Version)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		log.Fatalf("error: %v", err)
	}
}

func usage() {
	fmt.Println("Usage: agy-muse-mcp <serve|init|token|approve|audit|version> [flags]")
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.json")
	_ = fs.Parse(args)

	if warn, err := config.CheckFilePermissions(*cfgPath); err != nil {
		return err
	} else if warn != "" {
		log.Printf("[agy-muse-mcp] security warning: %s", warn)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := config.ValidateSigningSecret(cfg.SigningSecret); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.PreviousSigningSecret) != "" {
		if err := config.ValidateSigningSecret(cfg.PreviousSigningSecret); err != nil {
			return fmt.Errorf("previous_signing_secret: %w", err)
		}
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	guard := auth.NewGuard(cfg)
	guard.SetTaskRunGenChecker(func(taskID string) (int, bool) {
		gen, status, gErr := st.GetTaskRunGenAndStatus(taskID)
		if gErr != nil {
			return 0, false
		}
		return gen, status == store.StatusRunning
	})
	artMgr, err := artifacts.NewManager(cfg, st, guard)
	if err != nil {
		return err
	}
	bridge := agy.NewBridge(cfg, st, artMgr, guard)
	mcpSrv := mcp.NewServer(cfg, st, guard, artMgr, bridge)

	mux := http.NewServeMux()
	mcpSrv.RegisterRoutes(mux)
	artMgr.RegisterRoutes(mux)

	secHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           secHandler,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       130 * time.Second,
		WriteTimeout:      130 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		bridge.RunScheduler(ctx)
	}()
	go func() {
		defer wg.Done()
		artMgr.RunReaper(ctx)
	}()
	go func() {
		defer wg.Done()
		watchConfig(ctx, *cfgPath, guard, artMgr, bridge, mcpSrv)
	}()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shCtx); err != nil {
			_ = srv.Close()
		}
	}()

	log.Printf("[agy-muse-mcp] listening on %s (public=%s)", cfg.ListenAddr, cfg.PublicURL)
	serveErr := srv.ListenAndServe()
	stop()
	<-shutdownDone
	wg.Wait()
	mcpSrv.Wait()
	if serveErr != nil && serveErr != http.ErrServerClosed {
		return serveErr
	}
	return nil
}

// watchConfig hot-reloads tokens, origin/ephemeral policy, and runtime limits on SIGHUP or config changes.
func watchConfig(ctx context.Context, cfgPath string, guard *auth.Guard, art *artifacts.Manager, bridge *agy.Bridge, mcpSrv *mcp.Server) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	var lastMod time.Time
	var lastSize int64
	if info, err := os.Stat(cfgPath); err == nil {
		lastMod = info.ModTime()
		lastSize = info.Size()
	}

	reload := func(reason string) bool {
		if warn, err := config.CheckFilePermissions(cfgPath); err != nil {
			log.Printf("[agy-muse-mcp] config reload (%s) rejected: %v", reason, err)
			return false
		} else if warn != "" {
			log.Printf("[agy-muse-mcp] security warning: %s", warn)
		}
		newCfg, err := config.Load(cfgPath)
		if err != nil {
			log.Printf("[agy-muse-mcp] config reload (%s) failed: %v", reason, err)
			return false
		}
		if err := config.ValidateSigningSecret(newCfg.SigningSecret); err != nil {
			log.Printf("[agy-muse-mcp] config reload (%s) rejected invalid signing_secret: %v", reason, err)
			return false
		}
		if strings.TrimSpace(newCfg.PreviousSigningSecret) != "" {
			if err := config.ValidateSigningSecret(newCfg.PreviousSigningSecret); err != nil {
				log.Printf("[agy-muse-mcp] config reload (%s) rejected invalid previous_signing_secret: %v", reason, err)
				return false
			}
		}
		guard.ReloadPolicy(newCfg)
		art.UpdateConfig(newCfg)
		bridge.UpdateConfig(newCfg)
		mcpSrv.UpdateConfig(newCfg)
		log.Printf("[agy-muse-mcp] reloaded config (%d token records, %s)", len(newCfg.Tokens), reason)
		return true
	}

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			if reload("SIGHUP") {
				if info, err := os.Stat(cfgPath); err == nil {
					lastMod = info.ModTime()
					lastSize = info.Size()
				}
			}
		case <-tick.C:
			info, err := os.Stat(cfgPath)
			if err != nil {
				continue
			}
			if !info.ModTime().Equal(lastMod) || info.Size() != lastSize {
				if reload("config change") {
					lastMod = info.ModTime()
					lastSize = info.Size()
				}
			}
		}
	}
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.json")
	publicURL := fs.String("public-url", "https://mcp.example.com", "public HTTPS base URL")
	listenAddr := fs.String("listen", "127.0.0.1:43100", "loopback listen address")
	projSpec := fs.String("project", "", "allowlisted project mapping: key:projectId[:environmentId]")
	force := fs.Bool("force", false, "overwrite existing config")
	_ = fs.Parse(args)

	if !*force {
		if _, err := os.Stat(*cfgPath); err == nil {
			return fmt.Errorf("config %s already exists (use --force to overwrite)", *cfgPath)
		}
	}
	cfg := config.DefaultConfig()
	cfg.PublicURL = strings.TrimRight(strings.TrimSpace(*publicURL), "/")
	cfg.ListenAddr = strings.TrimSpace(*listenAddr)
	cfg.SigningSecret = config.RandomHex(32)
	cfg.TrustedProxyHeader = ""
	cfg.ApplyDefaults()
	if strings.TrimSpace(*projSpec) != "" {
		parts := strings.Split(strings.TrimSpace(*projSpec), ":")
		if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("invalid --project %q (expected key:projectId[:environmentId])", *projSpec)
		}
		envID := ""
		if len(parts) == 3 {
			envID = parts[2]
		}
		cfg.AllowedProjects[parts[0]] = config.ProjectTarget{ProjectID: parts[1], EnvironmentID: envID}
		cfg.DefaultProjectKey = parts[0]
	}

	rawMuse, recMuse, err := config.GenerateToken(config.RoleMuse, "muse-primary")
	if err != nil {
		return err
	}
	rawAgy, recAgy, err := config.GenerateToken(config.RoleAntigravity, "antigravity-server")
	if err != nil {
		return err
	}
	rawAdm, recAdm, err := config.GenerateToken(config.RoleAdmin, "local-admin")
	if err != nil {
		return err
	}
	cfg.Tokens = []config.TokenRecord{recMuse, recAgy, recAdm}
	if err := config.Save(*cfgPath, &cfg); err != nil {
		return err
	}
	out := map[string]any{
		"config_path": *cfgPath,
		"public_url":  cfg.PublicURL,
		"tokens": map[string]string{
			"muse":        rawMuse,
			"antigravity": rawAgy,
			"admin":       rawAdm,
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func cmdToken(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: agy-muse-mcp token <create|revoke|list> [flags]")
	}
	action := args[0]
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.json")
	role := fs.String("role", "", "role: muse|antigravity|admin")
	label := fs.String("label", "", "token label")
	tokID := fs.String("id", "", "token ID to revoke")
	_ = fs.Parse(args[1:])

	switch action {
	case "list":
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		for _, t := range cfg.Tokens {
			fmt.Printf("%s\trole=%s\trevoked=%v\tlabel=%s\tcreated=%s\n", t.ID, t.Role, t.Revoked, t.Label, t.CreatedAt)
		}
		return nil
	case "create":
		return config.WithLock(*cfgPath, func() error {
			cfg, err := config.LoadRaw(*cfgPath)
			if err != nil {
				return err
			}
			raw, rec, err := config.GenerateToken(*role, *label)
			if err != nil {
				return err
			}
			cfg.Tokens = append(cfg.Tokens, rec)
			if err := config.Save(*cfgPath, cfg); err != nil {
				return err
			}
			fmt.Printf("id=%s\nrole=%s\ntoken=%s\n", rec.ID, rec.Role, raw)
			return nil
		})
	case "revoke":
		return config.WithLock(*cfgPath, func() error {
			cfg, err := config.LoadRaw(*cfgPath)
			if err != nil {
				return err
			}
			found := false
			for i := range cfg.Tokens {
				if cfg.Tokens[i].ID == *tokID {
					cfg.Tokens[i].Revoked = true
					found = true
				}
			}
			if !found {
				return fmt.Errorf("token id %q not found", *tokID)
			}
			if err := config.Save(*cfgPath, cfg); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "revoked %s (running server auto-reloads within 5s or immediately on SIGHUP)\n", *tokID)
			return nil
		})
	default:
		return fmt.Errorf("unknown token subcommand %q", action)
	}
}

func cmdApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.json")
	taskID := fs.String("task", "", "task ID")
	allow := fs.Bool("allow", false, "approve task")
	deny := fs.Bool("deny", false, "deny task")
	note := fs.String("note", "", "operator note")
	_ = fs.Parse(args)
	if *taskID == "" || (*allow == *deny) {
		return fmt.Errorf("specify --task <id> and exactly one of --allow or --deny")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	t, prevConvID, err := st.ApproveHumanTaskWithPrevConv(*taskID, *allow, *note)
	if err != nil {
		return err
	}
	if !*allow && prevConvID != "" {
		cCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = agy.NewBridge(cfg, st, nil, nil).CancelConversation(cCtx, prevConvID)
		cancel()
	}
	fmt.Printf("task=%s status=%s\n", t.ID, t.Status)
	return nil
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "path to config.json")
	limit := fs.Int("limit", 30, "max rows")
	_ = fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	entries, err := st.ListAudit(*limit)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}
