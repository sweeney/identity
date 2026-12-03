package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/sweeney/common/backup"
	"github.com/sweeney/common/web/httputil"
	"github.com/sweeney/common/web/ratelimit"
	"github.com/sweeney/identity/internal/auth"
	"github.com/sweeney/identity/internal/config"
	"github.com/sweeney/identity/internal/db"
	"github.com/sweeney/identity/internal/domain"
	"github.com/sweeney/identity/internal/handler/admin"
	apihandler "github.com/sweeney/identity/internal/handler/api"
	oauthhandler "github.com/sweeney/identity/internal/handler/oauth"
	"github.com/sweeney/identity/internal/service"
	"github.com/sweeney/identity/internal/store"
	"github.com/sweeney/identity/internal/ui"
)

// runIdentity dispatches identity subcommand flags and serves by default.
// Accepts both `identity-server <flags>` (legacy, via dispatch) and
// `identity-server identity <flags>` forms with identical semantics.
func runIdentity(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "--reset-admin":
			return resetAdmin()
		case "--rotate-jwt-key":
			return runDBCommand(rotateJWTSecret)
		case "--clear-prev-jwt-key":
			return runDBCommand(clearPrevJWTSecret)
		case "--list-backups":
			return listBackups()
		case "--restore-backup":
			key := ""
			if len(args) > 1 {
				key = args[1]
			}
			return restoreBackup(key)
		case "--help", "-h", "help":
			printIdentityUsage()
			return nil
		default:
			printIdentityUsage()
			return fmt.Errorf("unknown identity flag: %s", args[0])
		}
	}
	return runIdentityServer()
}

func printIdentityUsage() {
	fmt.Println("Usage: identity-server identity [flags]")
	fmt.Println()
	fmt.Println("Flags:")
	fmt.Println("  (none)                  Start the identity HTTP server")
	fmt.Println("  --reset-admin           Reset the admin password (interactive)")
	fmt.Println("  --rotate-jwt-key        Generate a new JWT signing key")
	fmt.Println("  --clear-prev-jwt-key    Remove the previous JWT key after rotation")
	fmt.Println("  --list-backups          List available R2 backups")
	fmt.Println("  --restore-backup [key]  Restore from an R2 backup (interactive if no key)")
	fmt.Println("  --help                  Show this help")
}

// runDBCommand opens the identity DB and runs a function against it.
func runDBCommand(fn func(*db.Database) error) error {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "identity.db"
	}
	database, err := db.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer database.Close()
	return fn(database)
}

// resetAdmin prompts for a new admin password and updates (or creates) the admin user.
func resetAdmin() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	database, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer database.Close()

	userStore := store.NewUserStore(database)
	tokenStore := store.NewTokenStore(database)
	backupMgr := &backup.NoopManager{}
	userSvc := service.NewUserService(userStore, tokenStore, backupMgr, nil, 100)

	// Find existing admin users
	users, err := userSvc.List()
	if err != nil {
		return fmt.Errorf("list users: %w", err)
	}

	var adminUser *domain.User
	for _, u := range users {
		if u.Role == domain.RoleAdmin {
			adminUser = u
			break
		}
	}

	reader := bufio.NewReader(os.Stdin)

	if adminUser == nil {
		fmt.Print("No admin user found. Enter username for new admin: ")
		username, _ := reader.ReadString('\n')
		username = strings.TrimSpace(username)
		if username == "" {
			return fmt.Errorf("username cannot be empty")
		}

		fmt.Print("Enter password: ")
		password, _ := reader.ReadString('\n')
		password = strings.TrimSpace(password)

		_, err := userSvc.Create(username, username, password, domain.RoleAdmin)
		if err != nil {
			return fmt.Errorf("create admin: %w", err)
		}
		fmt.Printf("Admin user %q created.\n", username)
		return nil
	}

	fmt.Printf("Resetting password for admin user %q\n", adminUser.Username)
	fmt.Print("Enter new password: ")
	password, _ := reader.ReadString('\n')
	password = strings.TrimSpace(password)

	_, err = userSvc.Update(adminUser.ID, service.UpdateUserInput{Password: &password})
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	// Revoke all tokens for the admin
	if err := tokenStore.RevokeAllForUser(adminUser.ID, domain.RevokeReasonPasswordChange); err != nil {
		return fmt.Errorf("revoke tokens: %w", err)
	}

	fmt.Printf("Password reset for %q. All existing sessions revoked.\n", adminUser.Username)
	return nil
}

func runIdentityServer() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// Database
	database, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer database.Close()

	// Stores
	userStore := store.NewUserStore(database)
	tokenStore := store.NewTokenStore(database)
	oauthClientStore := store.NewOAuthClientStore(database)
	oauthCodeStore := store.NewOAuthCodeStore(database)
	auditStore := store.NewAuditStore(database)
	deviceAuthStore := store.NewDeviceAuthorizationStore(database)
	claimCodeStore := store.NewClaimCodeStore(database)

	// JWT signing keys and session secret (all DB-managed, generated on first run)
	secrets, err := resolveServerSecrets(database)
	if err != nil {
		return fmt.Errorf("server secrets: %w", err)
	}

	issuer, err := auth.NewTokenIssuer(secrets.JWTCurrent, secrets.JWTPrevious, cfg.JWTIssuer, cfg.AccessTokenTTL)
	if err != nil {
		return fmt.Errorf("jwt issuer: %w", err)
	}

	// Backup manager
	var backupMgr domain.BackupService
	if cfg.R2Configured() {
		uploader, err := backup.NewR2Uploader(backup.R2Config{
			AccountID:       cfg.R2AccountID,
			AccessKeyID:     cfg.R2AccessKeyID,
			SecretAccessKey: cfg.R2SecretAccessKey,
			BucketName:      cfg.R2BucketName,
		})
		if err != nil {
			return fmt.Errorf("r2 uploader: %w", err)
		}
		mgr := backup.NewManager(backup.Config{
			DBPath:      cfg.DBPath,
			BucketName:  cfg.R2BucketName,
			Env:         string(cfg.Env),
			ServiceName: "identity",
			// Throttle triggered backups. The comment this replaces claimed
			// triggers only come from user/admin mutations, but WebAuthnService
			// fires them from FinishRegistration and DeleteCredential too, and
			// both routes sit behind requireUserAuth rather than RequireAdmin.
			// A plain user could therefore loop register/delete-passkey and
			// force a full-database upload on every iteration — the coalescing
			// channel caps concurrency at one, not the sustained rate.
			MinInterval:  5 * time.Minute,
			Schedule:     cfg.BackupSchedule,
			ScheduleHour: cfg.BackupHour,
		}, uploader, backupAuditRecorder(auditStore))
		backupMgr = mgr
	} else {
		log.Println("warning: R2 backup not configured — backups disabled")
		backupMgr = &backup.NoopManager{}
	}

	// Services
	authSvc := service.NewAuthService(issuer, userStore, tokenStore, oauthClientStore, backupMgr, auditStore, cfg.RefreshTokenTTL)
	if cfg.DebugRefreshLog {
		authSvc.EnableRefreshDebugLog()
		log.Printf("DEBUG_REFRESH_LOG on: logging every refresh-token rotation with token suffixes")
	}
	userSvc := service.NewUserService(userStore, tokenStore, backupMgr, auditStore, 10)
	oauthSvc := service.NewOAuthService(authSvc, issuer, oauthClientStore, oauthCodeStore, auditStore, 60*time.Second)
	deviceSvc := service.NewDeviceFlowService(authSvc, oauthClientStore, deviceAuthStore, claimCodeStore, tokenStore, auditStore, service.DeviceFlowConfig{
		DeviceCodeTTL:   10 * time.Minute,
		PollInterval:    5,
		VerificationURI: cfg.JWTIssuer + "/oauth/device",
	})

	// WebAuthn / Passkeys (optional — enabled when WEBAUTHN_RP_ID is set, or automatically in development)
	var webauthnSvc service.WebAuthnServicer
	if cfg.WebAuthnConfigured() {
		waCredStore := store.NewWebAuthnCredentialStore(database)
		waChallengeStore := store.NewWebAuthnChallengeStore(database)
		wa, waErr := auth.NewWebAuthn(cfg.WebAuthnRPID, cfg.WebAuthnRPDisplayName, cfg.WebAuthnRPOrigins)
		if waErr != nil {
			return fmt.Errorf("webauthn: %w", waErr)
		}
		webauthnSvc = service.NewWebAuthnService(wa, authSvc, userStore, waCredStore, waChallengeStore, auditStore, backupMgr)
		log.Printf("passkeys enabled (RP ID: %s, origins: %v)", cfg.WebAuthnRPID, cfg.WebAuthnRPOrigins)
	} else {
		log.Println("passkeys disabled (set WEBAUTHN_RP_ID to enable)")
	}

	// First-run seed: create admin user if no users exist yet
	if err := seedIfEmpty(userSvc, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		return fmt.Errorf("seed: %w", err)
	}

	// Background tasks
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if m, ok := backupMgr.(*backup.Manager); ok {
		m.Start(ctx)
	}

	// WebAuthn challenge store for cleanup (may be nil if passkeys disabled)
	var waChallengeStore *store.WebAuthnChallengeStore
	if cfg.WebAuthnConfigured() {
		waChallengeStore = store.NewWebAuthnChallengeStore(database)
	}

	prune := func() {
		if err := tokenStore.DeleteExpiredAndOldRevoked(7); err != nil {
			log.Printf("token cleanup error: %v", err)
		}
		if err := oauthCodeStore.DeleteExpiredAndUsed(); err != nil {
			log.Printf("oauth code cleanup error: %v", err)
		}
		if err := deviceAuthStore.DeleteExpired(); err != nil {
			log.Printf("device authorization cleanup error: %v", err)
		}
		if waChallengeStore != nil {
			if err := waChallengeStore.DeleteExpired(); err != nil {
				log.Printf("webauthn challenge cleanup error: %v", err)
			}
		}
	}

	// Cleanup goroutine: prune expired/old-revoked tokens, auth codes, and
	// challenges every 24h — and once at startup.
	//
	// The ticker alone meant a service that restarts more often than once a day
	// never pruned at all: deploys, config changes and crashes all reset it, so
	// on a frequently-deployed host expired tokens, used auth codes and spent
	// WebAuthn challenges accumulated indefinitely.
	go func() {
		prune()

		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				prune()
			}
		}
	}()

	// Rate limiters
	// Strict: 5 req/min (≈0.083/s) with burst of 5 for auth endpoints
	// General: 120 req/min (2/s) with burst of 30 for all other endpoints.
	// Static assets and /health are exempt (see rateLimitExempt) so normal
	// browsing — which fans out into many asset requests per page — does not
	// exhaust a shared (e.g. home-NAT) per-IP bucket.
	if cfg.RateLimitDisabled && cfg.IsProduction() {
		log.Println("WARNING: RATE_LIMIT_DISABLED ignored in production")
		cfg.RateLimitDisabled = false
	}
	var authRateLimiter, generalRateLimiter *ratelimit.Limiter
	if !cfg.RateLimitDisabled {
		authRateLimiter = ratelimit.NewLimiter(5.0/60.0, 5, cfg.TrustProxy)
		generalRateLimiter = ratelimit.NewLimiter(120.0/60.0, 30, cfg.TrustProxy)
		if cfg.TrustProxyCIDRs != "" {
			// Replace the default trust set (loopback + private ranges) before
			// any request is served. CF-Connecting-IP is honoured only from
			// these addresses; everything else is keyed on its peer address.
			trusted, err := httputil.ParseTrustedProxies(cfg.TrustProxyCIDRs)
			if err != nil {
				return fmt.Errorf("trusted proxies: %w", err)
			}
			httputil.DefaultTrustedProxies = trusted
			log.Printf("trusting CF-Connecting-IP only from: %s", cfg.TrustProxyCIDRs)
		}
		if len(cfg.RateLimitAllowlist) > 0 {
			log.Printf("rate limiting enabled (%d allowlisted IP/CIDR entries)", len(cfg.RateLimitAllowlist))
		} else {
			log.Println("rate limiting enabled")
		}
	} else {
		log.Println("rate limiting disabled (RATE_LIMIT_DISABLED)")
	}

	// rateLimitAllowed reports whether a request comes from an allowlisted IP and
	// should bypass rate limiting entirely. Uses the same IP extraction as the
	// limiter so an allowlisted address matches the key the limiter would key on.
	rateLimitAllowed := func(r *http.Request) bool {
		return config.IPAllowed(cfg.RateLimitAllowlist, httputil.ExtractClientIP(r, cfg.TrustProxy))
	}

	// wrapAuth applies the strict rate limiter to a handler if rate limiting is
	// enabled, bypassing it for allowlisted IPs.
	wrapAuth := func(h http.Handler) http.Handler {
		if authRateLimiter == nil {
			return h
		}
		limited := authRateLimiter.Middleware(h)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if rateLimitAllowed(r) {
				h.ServeHTTP(w, r)
				return
			}
			limited.ServeHTTP(w, r)
		})
	}

	// HTTP mux
	mux := http.NewServeMux()
	apiRouter := apihandler.NewRouter(issuer, authSvc, userSvc, webauthnSvc, cfg.TrustProxy)

	// Auth endpoints get strict rate limiting; wrap only the login path
	// and let the rest of the API router handle other /api/v1/ paths.
	mux.Handle("POST /api/v1/auth/login", wrapAuth(apiRouter))
	mux.Handle("POST /api/v1/webauthn/login/begin", wrapAuth(apiRouter))
	mux.Handle("POST /api/v1/webauthn/login/finish", wrapAuth(apiRouter))
	mux.Handle("/api/v1/", apiRouter)
	// All auth endpoints that accept credentials must use the strict rate limiter:
	//   POST /api/v1/auth/login, POST /oauth/token, POST /oauth/authorize, POST /admin/login
	oauthRouter := oauthhandler.NewRouter(oauthSvc, cfg.TrustProxy, issuer, authSvc, webauthnSvc, deviceSvc, secrets.Session, cfg.SiteName)
	for _, route := range strictOAuthRoutes() {
		mux.Handle(route, wrapAuth(oauthRouter))
	}
	mux.Handle("/oauth/", oauthRouter)
	adminRouter := admin.NewRouter(admin.Config{
		SessionSecret: secrets.Session,
		Production:    cfg.IsProduction(),
		TrustProxy:    cfg.TrustProxy,
		SiteName:      cfg.SiteName,
	}, authSvc, userSvc, oauthClientStore, auditStore, backupMgr, issuer, webauthnSvc, deviceSvc)
	mux.Handle("POST /admin/login", wrapAuth(adminRouter))
	// All admin POST endpoints that call verifyAdminPassword must use the strict rate
	// limiter (5/min) so password re-confirmation cannot be brute-forced faster than login.
	mux.Handle("POST /admin/users/{id}/edit", wrapAuth(adminRouter))
	mux.Handle("POST /admin/users/{id}/delete", wrapAuth(adminRouter))
	mux.Handle("POST /admin/oauth/{id}/edit", wrapAuth(adminRouter))
	mux.Handle("POST /admin/oauth/{id}/delete", wrapAuth(adminRouter))
	mux.Handle("POST /admin/oauth/{id}/generate-secret", wrapAuth(adminRouter))
	mux.Handle("POST /admin/oauth/{id}/rotate-secret", wrapAuth(adminRouter))
	mux.Handle("POST /admin/oauth/{id}/clear-prev-secret", wrapAuth(adminRouter))
	mux.Handle("/admin/", adminRouter)
	staticFS, _ := fs.Sub(ui.StaticFS, "static")
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	homeHTML, _ := ui.TemplateFS.ReadFile("templates/home.html")
	homeTmpl, _ := template.New("home").Funcs(template.FuncMap{
		"assetVer": func() string { return ui.AssetVersion },
	}).Parse(string(homeHTML))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		homeTmpl.Execute(w, map[string]string{"SiteName": cfg.SiteName}) //nolint:errcheck
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","version":%q}`, version)
	})
	mux.Handle("GET /.well-known/jwks.json", jwksHandler(issuer))
	mux.Handle("GET /.well-known/oauth-authorization-server", oauthRouter)
	mux.HandleFunc("/openapi.yaml", specYAMLHandler)
	mux.HandleFunc("/openapi.json", specJSONHandler)

	// Build the handler chain: rate limit -> security headers -> mux.
	// Exempt paths skip the general limiter but still get security headers.
	var handler http.Handler = securityHeaders(mux, cfg.CORSOrigins, cfg.Env == config.EnvDevelopment)
	if generalRateLimiter != nil {
		secured := handler
		limited := generalRateLimiter.Middleware(secured)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if rateLimitExempt(r.URL.Path) || rateLimitAllowed(r) {
				secured.ServeHTTP(w, r)
				return
			}
			limited.ServeHTTP(w, r)
		})
	}

	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("listening on :%d [%s]", cfg.Port, cfg.Env)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-stop
	log.Println("shutting down...")
	cancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	return srv.Shutdown(shutdownCtx)
}

// strictOAuthRoutes lists the /oauth POST routes that accept credentials and so
// must be wrapped in the strict auth rate limiter (registered before the broad
// "/oauth/" catch-all). Each route checks a password or client secret, making it
// a brute-force surface. Returned as data so the rate-limit wiring test can
// assert against the exact set the server registers.
func strictOAuthRoutes() []string {
	return []string{
		"POST /oauth/token",
		"POST /oauth/authorize",
		"POST /oauth/introspect",
		// deviceVerifyPost validates username+password (h.authSvc.AuthorizeUser),
		// so it is a brute-force surface and needs the strict limiter — unlike
		// GET /oauth/device (the page) and POST /oauth/device/passkey (token, no
		// password), which fall through to the general "/oauth/" limiter.
		"POST /oauth/device",
	}
}

// securityHeaders wraps a handler with standard security response headers.
// rateLimitExempt reports whether a path bypasses the general rate limiter.
// Static assets and the health check are cheap, unauthenticated, and not a
// brute-force surface. They are excluded so that a single page load — which a
// browser expands into many /static/ requests — does not drain the per-IP
// bucket and 429 a subsequent real request. Credential and API paths are never
// exempt; the strict auth limiter still guards login endpoints separately.
func rateLimitExempt(path string) bool {
	return path == "/health" || strings.HasPrefix(path, "/static/")
}

func securityHeaders(next http.Handler, allowedOrigins []string, devMode bool) http.Handler {
	// Build origin lookup set once at startup.
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[o] = true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		csp := "default-src 'self'; " +
			"style-src 'self' 'unsafe-inline'; " +
			"script-src 'self'; " +
			"img-src 'self' data:; " +
			"frame-ancestors 'none'; " +
			"form-action 'self'"

		// OAuth authorize forms redirect to client redirect URIs after submission.
		// Modern browsers enforce form-action on redirect destinations, so we
		// must allow CORS origins (which are the client app origins).
		if len(allowedOrigins) > 0 {
			for _, o := range allowedOrigins {
				csp += " " + o
			}
		}

		w.Header().Set("Content-Security-Policy", csp)

		// CORS for API and OAuth token endpoints (needed by SPA clients)
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/") || path == "/oauth/token" {
			w.Header().Set("Vary", "Origin")
			origin := r.Header.Get("Origin")
			if origin != "" && isAllowedOrigin(origin, allowed, devMode) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "86400")
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// jwksHandler serves the JSON Web Key Set at /.well-known/jwks.json.
// Consuming services use this to fetch the public key for JWT verification.
func jwksHandler(issuer *auth.TokenIssuer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		json.NewEncoder(w).Encode(issuer.JWKS()) //nolint:errcheck
	})
}

// isAllowedOrigin checks whether the given origin is in the allowlist.
// In dev mode with an empty allowlist, any http://localhost origin is allowed.
// If "http://localhost" (no port) appears in the allowlist, it matches any
// http://localhost:PORT origin, enabling a single CORS_ORIGINS entry to cover
// all local dev ports.
// Wildcard entries like "https://*.example.com" match any
// "https://<subdomain>.example.com" origin with the same scheme.
func isAllowedOrigin(origin string, allowed map[string]bool, devMode bool) bool {
	if allowed[origin] {
		return true
	}
	// HasPrefix-on-string checks are unsafe for host matching because
	// "http://localhost.attacker.example" would match. Parse the origin
	// and compare host explicitly.
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}

	// Wildcard subdomain matching: "https://*.example.com" in the allowlist
	// matches any "https://<subdomain>.example.com". Scheme must match.
	// u.Hostname() strips any port before the suffix check.
	for entry := range allowed {
		wu, err := url.Parse(entry)
		if err != nil || wu.Scheme != u.Scheme || !strings.HasPrefix(wu.Host, "*.") {
			continue
		}
		if strings.HasSuffix(u.Hostname(), wu.Host[1:]) {
			return true
		}
	}

	if u.Scheme != "http" {
		return false
	}
	isLocalhostHost := u.Host == "localhost" || strings.HasPrefix(u.Host, "localhost:")
	if !isLocalhostHost {
		return false
	}
	if allowed["http://localhost"] {
		return true
	}
	if devMode && len(allowed) == 0 {
		return true
	}
	return false
}

// backupAuditRecorder adapts a domain.AuditRepository into the
// backup.EventRecorder callback that common/backup expects. The common
// module is intentionally unaware of identity's domain types, so this is
// where the two sides meet.
func backupAuditRecorder(audit domain.AuditRepository) backup.EventRecorder {
	if audit == nil {
		return nil
	}
	return func(success bool, detail string) {
		eventType := domain.EventBackupSuccess
		if !success {
			eventType = domain.EventBackupFailure
		}
		_ = audit.Record(&domain.AuthEvent{
			ID:         uuid.New().String(),
			EventType:  eventType,
			Username:   "system",
			Detail:     detail,
			OccurredAt: time.Now().UTC(),
		})
	}
}
