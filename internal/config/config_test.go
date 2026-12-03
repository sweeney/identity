package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sweeney/identity/internal/config"
)

func TestLoad_AllEnvSet(t *testing.T) {
	t.Setenv("DB_PATH", "/tmp/test.db")
	t.Setenv("PORT", "9090")
	t.Setenv("R2_ACCOUNT_ID", "acct123")
	t.Setenv("R2_ACCESS_KEY_ID", "key123")
	t.Setenv("R2_SECRET_ACCESS_KEY", "secret123")
	t.Setenv("R2_BUCKET_NAME", "my-bucket")
	t.Setenv("ADMIN_USERNAME", "admin")
	t.Setenv("ADMIN_PASSWORD", "securepassword1")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, "/tmp/test.db", cfg.DBPath)
	assert.Equal(t, 9090, cfg.Port)
	assert.Equal(t, "admin", cfg.AdminUsername)
	assert.Equal(t, "securepassword1", cfg.AdminPassword)
}

func TestLoad_MinimalConfig(t *testing.T) {
	// No env vars at all — should succeed (JWT key managed by DB)

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, 8181, cfg.Port)
	assert.Equal(t, "identity.db", cfg.DBPath)
	assert.Equal(t, 15*time.Minute, cfg.AccessTokenTTL)
	assert.Equal(t, 30*24*time.Hour, cfg.RefreshTokenTTL)
}

func TestLoad_InvalidPort(t *testing.T) {
	t.Setenv("PORT", "notanumber")

	_, err := config.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PORT")
}

func TestLoad_RateLimitDisabledInProduction(t *testing.T) {
	// Verify that config correctly loads both RATE_LIMIT_DISABLED and production env.
	// The production guard in main.go overrides cfg.RateLimitDisabled when IsProduction() is true.
	t.Setenv("RATE_LIMIT_DISABLED", "1")
	t.Setenv("IDENTITY_ENV", "production")
	t.Setenv("JWT_ISSUER", "https://id.example.com")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.True(t, cfg.RateLimitDisabled, "config should load the flag as-is")
	assert.True(t, cfg.IsProduction(), "should be production")

	// Simulate the production guard from main.go
	if cfg.RateLimitDisabled && cfg.IsProduction() {
		cfg.RateLimitDisabled = false
	}
	assert.False(t, cfg.RateLimitDisabled, "production guard should override the flag")
}

func TestLoad_RateLimitDisabledInDevelopment(t *testing.T) {
	t.Setenv("RATE_LIMIT_DISABLED", "1")
	t.Setenv("IDENTITY_ENV", "development")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.True(t, cfg.RateLimitDisabled, "should be disabled in development")
	assert.False(t, cfg.IsProduction())
}

func TestLoad_WebAuthnDefaultsInDevelopment(t *testing.T) {
	// In development mode with no WEBAUTHN_RP_ID set, defaults to localhost
	t.Setenv("IDENTITY_ENV", "development")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.True(t, cfg.WebAuthnConfigured())
	assert.Equal(t, "localhost", cfg.WebAuthnRPID)
	assert.Equal(t, "Identity Service", cfg.WebAuthnRPDisplayName)
	assert.Contains(t, cfg.WebAuthnRPOrigins, "http://localhost:8181")
}

func TestLoad_WebAuthnExplicitConfig(t *testing.T) {
	t.Setenv("IDENTITY_ENV", "production")
	t.Setenv("JWT_ISSUER", "https://id.example.com")
	t.Setenv("WEBAUTHN_RP_ID", "example.com")
	t.Setenv("WEBAUTHN_RP_DISPLAY_NAME", "Example Identity")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "https://id.example.com,https://other.example.com")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.True(t, cfg.WebAuthnConfigured())
	assert.Equal(t, "example.com", cfg.WebAuthnRPID)
	assert.Equal(t, "Example Identity", cfg.WebAuthnRPDisplayName)
	assert.Equal(t, []string{"https://id.example.com", "https://other.example.com"}, cfg.WebAuthnRPOrigins)
}

func TestLoad_WebAuthnDerivedOrigin(t *testing.T) {
	// When RP ID is set but origins are not, derive from RP ID
	t.Setenv("IDENTITY_ENV", "production")
	t.Setenv("JWT_ISSUER", "https://id.example.com")
	t.Setenv("WEBAUTHN_RP_ID", "example.com")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, []string{"https://example.com"}, cfg.WebAuthnRPOrigins)
}

func TestLoad_WebAuthnDisabledInProduction(t *testing.T) {
	// In production with no WEBAUTHN_RP_ID, passkeys are disabled
	t.Setenv("IDENTITY_ENV", "production")
	t.Setenv("JWT_ISSUER", "https://id.example.com")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.False(t, cfg.WebAuthnConfigured())
	assert.Empty(t, cfg.WebAuthnRPID)
}

func TestLoad_WebAuthnCustomPort(t *testing.T) {
	// In dev mode with custom port, that port is included in origins
	t.Setenv("IDENTITY_ENV", "development")
	t.Setenv("PORT", "4000")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Contains(t, cfg.WebAuthnRPOrigins, "http://localhost:4000")
}

func TestLoad_WebAuthnDoesNotMergeCORSOrigins(t *testing.T) {
	// CORS origins should NOT be merged into WebAuthn origins (configured independently)
	t.Setenv("IDENTITY_ENV", "development")
	t.Setenv("CORS_ORIGINS", "http://localhost:9093,http://localhost:3000")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Contains(t, cfg.WebAuthnRPOrigins, "http://localhost:8181")
	assert.NotContains(t, cfg.WebAuthnRPOrigins, "http://localhost:9093")
	assert.NotContains(t, cfg.WebAuthnRPOrigins, "http://localhost:3000")
}

func TestConfig_Production_JWTIssuer_RequiresHTTPS(t *testing.T) {
	t.Setenv("IDENTITY_ENV", "production")
	t.Setenv("JWT_ISSUER", "id.example.com")

	_, err := config.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "https")
}

func TestConfig_Production_JWTIssuer_HTTPSIsValid(t *testing.T) {
	t.Setenv("IDENTITY_ENV", "production")
	t.Setenv("JWT_ISSUER", "https://id.example.com")

	cfg, err := config.Load()
	require.NoError(t, err)
	assert.Equal(t, "https://id.example.com", cfg.JWTIssuer)
}

func TestConfig_Development_JWTIssuer_DefaultsToLocalhost(t *testing.T) {
	t.Setenv("IDENTITY_ENV", "development")
	// JWT_ISSUER not set — defaults to http://localhost:{Port} so discovery metadata has valid URLs

	cfg, err := config.Load()
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:8181", cfg.JWTIssuer)
}

func TestLoad_BackupSchedule_DefaultsToEmpty(t *testing.T) {
	cfg, err := config.Load()
	require.NoError(t, err)
	assert.Equal(t, "", cfg.BackupSchedule) // backup.NewManager normalises "" → "daily"
}

func TestLoad_BackupSchedule_ValidValues(t *testing.T) {
	for _, v := range []string{"daily", "weekly", "monthly", "off"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("BACKUP_SCHEDULE", v)
			cfg, err := config.Load()
			require.NoError(t, err)
			assert.Equal(t, v, cfg.BackupSchedule)
		})
	}
}

func TestLoad_BackupSchedule_InvalidValue(t *testing.T) {
	t.Setenv("BACKUP_SCHEDULE", "hourly")
	_, err := config.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "BACKUP_SCHEDULE")
}

func TestLoad_BackupHour_DefaultsTo3(t *testing.T) {
	cfg, err := config.Load()
	require.NoError(t, err)
	assert.Equal(t, 3, cfg.BackupHour)
}

func TestLoad_BackupHour_ExplicitValue(t *testing.T) {
	t.Setenv("BACKUP_HOUR", "14")
	cfg, err := config.Load()
	require.NoError(t, err)
	assert.Equal(t, 14, cfg.BackupHour)
}

func TestLoad_BackupHour_InvalidValue(t *testing.T) {
	for _, bad := range []string{"24", "-1", "noon"} {
		t.Run(bad, func(t *testing.T) {
			t.Setenv("BACKUP_HOUR", bad)
			_, err := config.Load()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "BACKUP_HOUR")
		})
	}
}

func TestLoad_RateLimitAllowlist(t *testing.T) {
	t.Setenv("RATE_LIMIT_ALLOWLIST", "1.2.3.4, 10.0.0.0/8, 2001:db8::/32")

	cfg, err := config.Load()
	require.NoError(t, err)
	require.Len(t, cfg.RateLimitAllowlist, 3)

	assert.True(t, config.IPAllowed(cfg.RateLimitAllowlist, "1.2.3.4"), "exact IPv4")
	assert.True(t, config.IPAllowed(cfg.RateLimitAllowlist, "10.255.1.1"), "inside IPv4 CIDR")
	assert.True(t, config.IPAllowed(cfg.RateLimitAllowlist, "2001:db8::1"), "inside IPv6 CIDR")
	assert.False(t, config.IPAllowed(cfg.RateLimitAllowlist, "1.2.3.5"), "different IPv4")
	assert.False(t, config.IPAllowed(cfg.RateLimitAllowlist, "8.8.8.8"), "outside any range")
}

func TestLoad_RateLimitAllowlist_Invalid(t *testing.T) {
	t.Setenv("RATE_LIMIT_ALLOWLIST", "1.2.3.4, not-an-ip")

	_, err := config.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "RATE_LIMIT_ALLOWLIST")
}

func TestIPAllowed_EmptyList(t *testing.T) {
	assert.False(t, config.IPAllowed(nil, "1.2.3.4"))
}

func TestLoad_DebugRefreshLog(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{{"", false}, {"0", false}, {"1", true}, {"true", true}, {"yes", false}} {
		t.Run("value="+tc.val, func(t *testing.T) {
			t.Setenv("DEBUG_REFRESH_LOG", tc.val)
			cfg, err := config.Load()
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.DebugRefreshLog)
		})
	}
}
