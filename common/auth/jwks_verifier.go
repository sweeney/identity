package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

// TokenParser is the minimal interface that auth middleware needs to
// validate Bearer tokens. Both *TokenIssuer (identity, in-process) and
// *JWKSVerifier (consuming services, over HTTP) implement it.
type TokenParser interface {
	Parse(ctx context.Context, tokenStr string) (*TokenClaims, error)
	ParseServiceToken(ctx context.Context, tokenStr string) (*ServiceTokenClaims, error)
}

// Private JWT claim structs for parsing — mirrors the shapes identity stamps
// on its tokens. Not exported; callers receive the typed *TokenClaims result.
type identityClaims struct {
	jwt.RegisteredClaims
	Username string `json:"usr"`
	Role     Role   `json:"rol"`
	IsActive bool   `json:"act"`
	Scope    string `json:"scope,omitempty"`
}

type serviceClaims struct {
	jwt.RegisteredClaims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope,omitempty"`
}

// Private JWK types for JSON deserialization of JWKS responses.
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

// Defaults for JWKSVerifier.
const (
	defaultJWKSCacheTTL   = 5 * time.Minute
	defaultJWKSRefetchMin = 10 * time.Second
	defaultJWKSTimeout    = 10 * time.Second

	// defaultJWKSMaxStale bounds how long a cached key may keep being served
	// after refetches start failing. Serving stale keys indefinitely means a
	// revoked key stays accepted for as long as the JWKS endpoint stays down —
	// which is precisely the window an attacker who forced that outage wants.
	defaultJWKSMaxStale = 30 * time.Minute

	// maxJWKSBytes bounds the JWKS response body. A key set holding a handful
	// of P-256 keys is well under a kilobyte.
	maxJWKSBytes = 1 << 20 // 1 MiB
)

// JWKSVerifierConfig configures a verifier that validates tokens issued by a
// remote identity service via its JWKS endpoint.
type JWKSVerifierConfig struct {
	// IssuerURL is the base URL of the identity service, e.g.
	// "http://localhost:8181". The verifier fetches JWKS from
	// {IssuerURL}/.well-known/jwks.json.
	IssuerURL string
	// Issuer is the expected JWT `iss` claim. Usually the same as
	// IssuerURL, but may differ if identity is behind a reverse proxy.
	// Required.
	Issuer string
	// HTTPClient is used for JWKS fetches. Defaults to a client with a
	// 10s timeout.
	HTTPClient *http.Client
	// CacheTTL is how long fetched JWKS remain valid before a refetch is
	// forced on the next Parse. Defaults to 5 minutes.
	CacheTTL time.Duration
	// RefetchMinInterval throttles refetches triggered by kid-miss to
	// avoid hammering the identity service if a bad token is replayed in
	// a tight loop. Defaults to 10s.
	RefetchMinInterval time.Duration

	// MaxStaleAge bounds how long a cached key may keep being served once
	// refetches are failing. Zero means defaultJWKSMaxStale. Past this age the
	// verifier reports ErrKeysUnavailable rather than continuing to honour keys
	// it can no longer confirm are still published.
	MaxStaleAge time.Duration
	// RequiredAudience, when non-empty, asserts that incoming tokens carry
	// a matching `aud` claim.
	RequiredAudience string
	// RequiredAudienceWarnOnly turns RequiredAudience into an observation
	// rather than a gate: a token that fails the check is still accepted, and
	// the mismatch is logged at warn level with the subject, the audience
	// presented and the one expected.
	//
	// Switching audience enforcement on is otherwise a guess. The identity
	// clients table says which registered clients *could* satisfy a given
	// audience; it cannot say which callers actually exist, so a caller that is
	// not in the table, or one nobody remembers, announces itself by breaking
	// in production. Run warn-only for a few days, read the log, then enforce
	// on evidence.
	//
	// Has no effect unless RequiredAudience is set.
	RequiredAudienceWarnOnly bool
	// Logger receives structured output for JWKS fetch failures, key
	// rotations, and stale-cache fallbacks. When nil, the verifier discards
	// all log output (it does not fall back to the global logger).
	Logger *slog.Logger
}

// JWKSVerifier validates ES256 JWTs against a JWKS served by the identity
// service. Keys are cached in memory with time-based invalidation and
// additionally refreshed on kid miss.
type JWKSVerifier struct {
	issuerURL                string
	issuer                   string
	requiredAudience         string
	requiredAudienceWarnOnly bool
	httpClient               *http.Client
	cacheTTL                 time.Duration
	refetchMin               time.Duration
	fetchTimeout             time.Duration
	maxStaleAge              time.Duration
	logger                   *slog.Logger

	sf singleflight.Group

	// Counters are atomic so Metrics() needs no lock for them.
	fetches     atomic.Uint64
	fetchErrors atomic.Uint64
	kidMisses   atomic.Uint64
	rotations   atomic.Uint64
	staleServed atomic.Uint64

	mu           sync.RWMutex
	keys         map[string]*ecdsa.PublicKey
	fetchedAt    time.Time
	lastMissAt   time.Time
	lastFetchErr string
}

// VerifierMetrics is a point-in-time snapshot of a JWKSVerifier's counters and
// cache state. Consumers poll it (e.g. from a /metrics or /healthz handler) and
// map it onto their own metrics backend.
//
// Note: FetchedAt is zero until the first token is verified (the JWKS is fetched
// lazily), and an old FetchedAt is the normal steady state — keys are cached and
// only refetched on TTL expiry or a kid miss. Treat these as diagnostics, not a
// liveness signal.
type VerifierMetrics struct {
	Fetches        uint64    // successful JWKS fetches
	FetchErrors    uint64    // failed fetch/decode attempts
	KidMisses      uint64    // tokens whose kid was not in the cache
	Rotations      uint64    // fetches that changed the set of key IDs
	StaleServed    uint64    // refetch failed but a cached key still verified
	KeyCount       int       // keys currently cached
	FetchedAt      time.Time // time of the last successful fetch (zero if none)
	LastFetchError string    // error string of the last failed fetch ("" if last fetch ok)
}

// Metrics returns a snapshot of the verifier's counters and cache state.
func (v *JWKSVerifier) Metrics() VerifierMetrics {
	v.mu.RLock()
	keyCount := len(v.keys)
	fetchedAt := v.fetchedAt
	lastErr := v.lastFetchErr
	v.mu.RUnlock()
	return VerifierMetrics{
		Fetches:        v.fetches.Load(),
		FetchErrors:    v.fetchErrors.Load(),
		KidMisses:      v.kidMisses.Load(),
		Rotations:      v.rotations.Load(),
		StaleServed:    v.staleServed.Load(),
		KeyCount:       keyCount,
		FetchedAt:      fetchedAt,
		LastFetchError: lastErr,
	}
}

// NewJWKSVerifier constructs a JWKSVerifier. No network I/O occurs here —
// the JWKS is fetched lazily on the first Parse call.
func NewJWKSVerifier(cfg JWKSVerifierConfig) (*JWKSVerifier, error) {
	if cfg.IssuerURL == "" {
		return nil, errors.New("IssuerURL is required")
	}
	if cfg.Issuer == "" {
		return nil, errors.New("Issuer is required")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultJWKSTimeout}
	}
	ttl := cfg.CacheTTL
	if ttl == 0 {
		ttl = defaultJWKSCacheTTL
	}
	refetch := cfg.RefetchMinInterval
	if refetch == 0 {
		refetch = defaultJWKSRefetchMin
	}
	fetchTimeout := defaultJWKSTimeout
	if client.Timeout > 0 {
		fetchTimeout = client.Timeout
	}
	maxStale := cfg.MaxStaleAge
	if maxStale == 0 {
		maxStale = defaultJWKSMaxStale
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &JWKSVerifier{
		issuerURL:                strings.TrimSuffix(cfg.IssuerURL, "/"),
		issuer:                   cfg.Issuer,
		requiredAudience:         cfg.RequiredAudience,
		requiredAudienceWarnOnly: cfg.RequiredAudienceWarnOnly,
		httpClient:               client,
		cacheTTL:                 ttl,
		refetchMin:               refetch,
		fetchTimeout:             fetchTimeout,
		maxStaleAge:              maxStale,
		logger:                   logger,
		keys:                     map[string]*ecdsa.PublicKey{},
	}, nil
}

// Issuer returns the expected issuer string.
func (v *JWKSVerifier) Issuer() string { return v.issuer }

// Parse validates tokenStr as an identity user access token.
func (v *JWKSVerifier) Parse(ctx context.Context, tokenStr string) (*TokenClaims, error) {
	if tokenStr == "" {
		return nil, ErrTokenInvalid
	}

	claims := &identityClaims{}
	_, err := v.parseJWT(ctx, tokenStr, claims, func(typ string) error {
		if typ == "at+jwt" {
			return errors.New("service token not accepted as user token")
		}
		return nil
	})
	if err != nil {
		return nil, classifyParseError(err)
	}
	v.reportAudience(claims.Subject, []string(claims.Audience))
	return &TokenClaims{
		UserID:    claims.Subject,
		Username:  claims.Username,
		Role:      claims.Role,
		IsActive:  claims.IsActive,
		Audience:  []string(claims.Audience),
		Scope:     claims.Scope,
		ExpiresAt: numericDateUnix(claims.ExpiresAt),
		IssuedAt:  numericDateUnix(claims.IssuedAt),
	}, nil
}

// ParseServiceToken validates tokenStr as an identity service (client_credentials) token.
func (v *JWKSVerifier) ParseServiceToken(ctx context.Context, tokenStr string) (*ServiceTokenClaims, error) {
	if tokenStr == "" {
		return nil, ErrTokenInvalid
	}

	claims := &serviceClaims{}
	_, err := v.parseJWT(ctx, tokenStr, claims, func(typ string) error {
		if typ != "at+jwt" {
			return errors.New("not a service token")
		}
		return nil
	})
	if err != nil {
		return nil, classifyParseError(err)
	}
	if claims.ClientID == "" {
		return nil, ErrTokenInvalid
	}
	v.reportAudience(claims.ClientID, []string(claims.Audience))
	return &ServiceTokenClaims{
		ClientID:  claims.ClientID,
		Audience:  []string(claims.Audience),
		Scope:     claims.Scope,
		JTI:       claims.ID,
		ExpiresAt: numericDateUnix(claims.ExpiresAt),
		IssuedAt:  numericDateUnix(claims.IssuedAt),
	}, nil
}

func (v *JWKSVerifier) parseJWT(ctx context.Context, tokenStr string, claims jwt.Claims, typGuard func(string) error) (*jwt.Token, error) {
	return jwt.ParseWithClaims(
		tokenStr,
		claims,
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			typ, _ := t.Header["typ"].(string)
			if typGuard != nil {
				if err := typGuard(typ); err != nil {
					return nil, err
				}
			}
			kid, _ := t.Header["kid"].(string)
			if kid == "" {
				return nil, errors.New("missing kid in token header")
			}
			return v.keyForKid(ctx, kid)
		},
		append(
			[]jwt.ParserOption{
				jwt.WithValidMethods([]string{"ES256"}),
				jwt.WithIssuer(v.issuer),
				jwt.WithExpirationRequired(),
			},
			v.optionalAudienceOption()...,
		)...,
	)
}

func (v *JWKSVerifier) optionalAudienceOption() []jwt.ParserOption {
	if v.requiredAudience == "" || v.requiredAudienceWarnOnly {
		// In warn-only mode the parser must not enforce, or there would be
		// nothing left to observe — the token would be rejected before
		// reportAudience ever saw it.
		return nil
	}
	return []jwt.ParserOption{jwt.WithAudience(v.requiredAudience)}
}

// reportAudience logs a token that would have been rejected had
// RequiredAudience been enforced. It is a no-op outside warn-only mode.
//
// subject identifies the caller for follow-up: the user id on a user token, the
// client id on a service token. Without it the log says only that something is
// wrong, not what to go and fix.
func (v *JWKSVerifier) reportAudience(subject string, audience []string) {
	if v.requiredAudience == "" || !v.requiredAudienceWarnOnly {
		return
	}
	if slices.Contains(audience, v.requiredAudience) {
		return
	}
	v.logger.Warn("token would be rejected by audience enforcement",
		"subject", subject,
		"presented_audience", audience,
		"required_audience", v.requiredAudience,
	)
}

func (v *JWKSVerifier) keyForKid(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	v.mu.RLock()
	key, have := v.keys[kid]
	stale := time.Since(v.fetchedAt) > v.cacheTTL
	// Throttle from the first miss onward. This used to require fetchedAt to be
	// non-zero, i.e. a previous *successful* fetch — so while the JWKS endpoint
	// was down, which is exactly when the throttle matters, it was disabled and
	// every request hammered it.
	throttled := !have && !v.lastMissAt.IsZero() && time.Since(v.lastMissAt) < v.refetchMin
	v.mu.RUnlock()

	if have && !stale {
		return key, nil
	}
	if !have {
		v.kidMisses.Add(1)
	}
	if !have && throttled {
		// The throttle exists to stop a kid-miss storm from hammering the
		// endpoint. When the last fetch succeeded and the cached set is still
		// fresh, the kid is already known to be absent: that is a verdict on
		// the token, not an outage. Report ErrKeysUnavailable only when the
		// throttle follows a failed fetch.
		v.mu.RLock()
		lastErr := v.lastFetchErr
		fetchedAt := v.fetchedAt
		v.mu.RUnlock()
		if lastErr == "" && !fetchedAt.IsZero() && time.Since(fetchedAt) <= v.cacheTTL {
			return nil, fmt.Errorf("unknown kid %q (refetch throttled, cached keys fresh)", kid)
		}
		return nil, fmt.Errorf("%w: unknown kid %q (refetch throttled)", ErrKeysUnavailable, kid)
	}

	// The fetch is shared by every caller that joins this flight, so it must
	// not inherit the winner's request context: one client giving up — a
	// timeout, a disconnect — would otherwise cancel the fetch for all of them
	// and fail an authentication that was about to succeed. Detach cancellation
	// but keep a deadline so a hung endpoint cannot pin the flight open.
	_, err, _ := v.sf.Do("jwks", func() (any, error) {
		v.mu.RLock()
		_, reHave := v.keys[kid]
		reStale := time.Since(v.fetchedAt) > v.cacheTTL
		v.mu.RUnlock()
		if reHave && !reStale {
			return nil, nil
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), v.fetchTimeout)
		defer cancel()
		return nil, v.refetch(fetchCtx)
	})

	v.mu.RLock()
	key, have = v.keys[kid]
	v.mu.RUnlock()

	if err != nil {
		if have {
			v.mu.RLock()
			staleFor := time.Since(v.fetchedAt)
			v.mu.RUnlock()
			// Serving a cached key through a brief outage is the right trade.
			// Serving one indefinitely is not: it means revoking a key has no
			// effect for as long as the endpoint stays unreachable.
			if staleFor > v.maxStaleAge {
				v.logger.Error("jwks refetch failed and cached keys are too old to serve",
					"kid", kid, "stale_for", staleFor, "max_stale", v.maxStaleAge, "err", err)
				return nil, fmt.Errorf("%w: cached keys stale for %s", ErrKeysUnavailable, staleFor)
			}
			v.staleServed.Add(1)
			v.logger.Error("jwks refetch failed, serving cached key", "kid", kid, "err", err)
			return key, nil
		}
		v.mu.Lock()
		v.lastMissAt = time.Now()
		v.mu.Unlock()
		// We could not check the token at all. That is our problem, not the
		// caller's — see ErrKeysUnavailable.
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}

	if !have {
		v.mu.Lock()
		v.lastMissAt = time.Now()
		v.mu.Unlock()
		// The fetch succeeded and the kid genuinely is not in the key set, so
		// this token was signed by a key this issuer does not publish. That is
		// a verdict on the token.
		return nil, fmt.Errorf("unknown kid %q after refetch", kid)
	}
	return key, nil
}

func (v *JWKSVerifier) refetch(ctx context.Context) error {
	keys, err := v.fetchKeys(ctx)
	if err != nil {
		v.fetchErrors.Add(1)
		v.mu.Lock()
		v.lastFetchErr = err.Error()
		v.mu.Unlock()
		v.logger.Error("jwks fetch failed", "url", v.issuerURL+"/.well-known/jwks.json", "err", err)
		return err
	}

	// Swap the key set and compute the rotation diff under the lock, but log
	// and increment counters after releasing it — never hold the write lock
	// across logging I/O that the Parse hot path contends on.
	v.mu.Lock()
	var added, removed []string
	if len(v.keys) > 0 {
		for kid := range keys {
			if _, had := v.keys[kid]; !had {
				added = append(added, kid)
			}
		}
		for kid := range v.keys {
			if _, still := keys[kid]; !still {
				removed = append(removed, kid)
			}
		}
	}
	v.keys = keys
	v.fetchedAt = time.Now()
	v.lastFetchErr = ""
	total := len(keys)
	v.mu.Unlock()

	v.fetches.Add(1)
	if len(added) > 0 || len(removed) > 0 {
		v.rotations.Add(1)
		v.logger.Info("jwks keys rotated", "added", added, "removed", removed, "total", total)
	}
	return nil
}

// fetchKeys retrieves and decodes the JWKS, returning the usable EC P-256 keys
// by kid. It performs no state mutation.
func (v *JWKSVerifier) fetchKeys(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	url := v.issuerURL + "/.well-known/jwks.json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build jwks request: %w", err)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}

	// A key set is a few hundred bytes. Decoding straight from the body meant
	// consuming whatever the endpoint chose to send: a compromised or
	// misconfigured endpoint, or anything answering in its place, could hand
	// back an unbounded stream and we would allocate all of it.
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		if mediaType, _, err := mime.ParseMediaType(ct); err != nil || mediaType != "application/json" {
			return nil, fmt.Errorf("jwks content-type %q is not application/json", ct)
		}
	}

	var set jwkSet
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	keys := make(map[string]*ecdsa.PublicKey, len(set.Keys))
	for _, j := range set.Keys {
		if j.Kty != "EC" || j.Crv != "P-256" || j.Kid == "" {
			continue
		}
		pub, err := jwkToECDSAPublic(j)
		if err != nil {
			continue
		}
		keys[j.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks contained no usable keys")
	}
	return keys, nil
}

func jwkToECDSAPublic(j jwk) (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil {
		return nil, fmt.Errorf("decode jwk.x: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil {
		return nil, fmt.Errorf("decode jwk.y: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// classifyParseError maps a jwt parse failure onto this package's errors.
//
// The distinction that matters is between "this token is bad" and "we could
// not check it". Callers sign users out on the former; flattening a JWKS
// outage into it would sign every user out across every service at once.
func classifyParseError(err error) error {
	if errors.Is(err, ErrKeysUnavailable) {
		return fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}
	if errors.Is(err, jwt.ErrTokenExpired) {
		return ErrTokenExpired
	}
	return ErrTokenInvalid
}

// numericDateUnix renders an optional registered date claim as unix seconds,
// or 0 when the claim is absent.
func numericDateUnix(d *jwt.NumericDate) int64 {
	if d == nil {
		return 0
	}
	return d.Unix()
}
