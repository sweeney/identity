package auth_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonauth "github.com/sweeney/identity/common/auth"
	"github.com/sweeney/identity/internal/domain"
)

// TestJWKSVerifier_ThrottledUnknownKidAfterSuccessfulFetchIsTokenInvalid
// asserts that an unknown kid during the refetch throttle window is a token
// verdict, not a key-availability outage, while the last fetch succeeded and
// the cached key set is still fresh.
func TestJWKSVerifier_ThrottledUnknownKidAfterSuccessfulFetchIsTokenInvalid(t *testing.T) {
	ti := mustIssuer(t, "https://id.example.com", 5*time.Minute)
	srv, fetches := newJWKSServer(t, ti)

	v, err := commonauth.NewJWKSVerifier(commonauth.JWKSVerifierConfig{
		IssuerURL:          srv.URL,
		Issuer:             "https://id.example.com",
		RefetchMinInterval: 10 * time.Second,
		CacheTTL:           time.Hour,
	})
	require.NoError(t, err)

	// Prime the cache with a valid token: the fetch succeeds and the set is fresh.
	tok, err := ti.Mint(domain.TokenClaims{UserID: "u", Username: "u", Role: domain.RoleUser, IsActive: true})
	require.NoError(t, err)
	_, err = v.Parse(context.Background(), tok)
	require.NoError(t, err)
	require.Equal(t, int32(1), fetches.Load())

	// A token from an unpublished key. The first miss refetches and confirms
	// the kid is absent; the second lands inside the throttle window.
	rotated := mustIssuer(t, "https://id.example.com", 5*time.Minute)
	bad, err := rotated.Mint(domain.TokenClaims{UserID: "u", Username: "u", Role: domain.RoleUser, IsActive: true})
	require.NoError(t, err)

	_, err = v.Parse(context.Background(), bad)
	require.ErrorIs(t, err, commonauth.ErrTokenInvalid)

	_, err = v.Parse(context.Background(), bad)
	require.Error(t, err)
	assert.ErrorIs(t, err, commonauth.ErrTokenInvalid)
	assert.NotErrorIs(t, err, commonauth.ErrKeysUnavailable)
	assert.Equal(t, int32(2), fetches.Load(), "a throttled miss must not refetch")

	// A real token keeps working.
	_, err = v.Parse(context.Background(), tok)
	require.NoError(t, err)
}

// TestJWKSVerifier_ThrottledUnknownKidAfterFailedFetchIsKeysUnavailable keeps
// the 503 path when the throttle follows a failed fetch.
func TestJWKSVerifier_ThrottledUnknownKidAfterFailedFetchIsKeysUnavailable(t *testing.T) {
	ti := mustIssuer(t, "https://id.example.com", 5*time.Minute)
	srv, fetches := newJWKSServer(t, ti)

	v, err := commonauth.NewJWKSVerifier(commonauth.JWKSVerifierConfig{
		IssuerURL:          srv.URL,
		Issuer:             "https://id.example.com",
		RefetchMinInterval: 10 * time.Second,
		CacheTTL:           time.Hour,
		HTTPClient:         srv.Client(),
	})
	require.NoError(t, err)

	// Prime the cache.
	tok, err := ti.Mint(domain.TokenClaims{UserID: "u", Username: "u", Role: domain.RoleUser, IsActive: true})
	require.NoError(t, err)
	_, err = v.Parse(context.Background(), tok)
	require.NoError(t, err)
	require.Equal(t, int32(1), fetches.Load())

	// The JWKS endpoint goes away.
	srv.Close()

	rotated := mustIssuer(t, "https://id.example.com", 5*time.Minute)
	bad, err := rotated.Mint(domain.TokenClaims{UserID: "u", Username: "u", Role: domain.RoleUser, IsActive: true})
	require.NoError(t, err)

	// First miss tries the fetch and fails: our problem, not the caller's.
	_, err = v.Parse(context.Background(), bad)
	require.ErrorIs(t, err, commonauth.ErrKeysUnavailable)

	// Inside the throttle, the last fetch failed, so it stays keys-unavailable.
	_, err = v.Parse(context.Background(), bad)
	require.ErrorIs(t, err, commonauth.ErrKeysUnavailable)
}
