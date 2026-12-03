# Identity Service

A self-hosted JWT authentication and identity management service. Single Go binary, SQLite database, exposed via Cloudflare Tunnel (always HTTPS in production).

## What it does

Provides user accounts, JWT-based sessions, OAuth 2.0 authorization code flow with PKCE, and passkey/WebAuthn authentication for web and mobile apps. An admin manages users, OAuth clients, and passkeys via a web UI or API. Apps authenticate users (by password or passkey), receive tokens, and use those tokens to call the Identity API or other protected services.

## Subcommand

```bash
identity-server                      # identity service (default; backward compat)
identity-server identity [flags]     # same as above, explicit
```

Legacy top-level flags (`--reset-admin`, `--rotate-jwt-key`, `--list-backups`, `--restore-backup`) route to identity for backward compatibility.

## Getting the full API spec

```bash
GET /openapi.json   # OpenAPI 3.0 spec as JSON
GET /openapi.yaml   # OpenAPI 3.0 spec as YAML
```

Human-readable guides are in `docs/`:
- `docs/api.md` — integration guide with Swift/Kotlin examples and error reference. The Device Authorization Grant section ([#device-authorization-flow-rfc-8628--firmware-guide](docs/api.md#device-authorization-flow-rfc-8628--firmware-guide)) is the canonical **firmware guide** for ESP32 / Arduino / IoT developers and AI coding agents building devices.
- `docs/api-walkthrough.md` — executable walkthrough showing every endpoint with real output
- `docs/auth-flows.md` — ASCII art diagrams of all auth flows
- `docs/passkeys.md` — passkey/WebAuthn setup, API reference, and integration guide
- `docs/audiences.md` — what the `aud` claim is for, what to put in an OAuth client's Audience field, and how the boundary is enforced
- `docs/verifying-tokens.md` — verifying Identity tokens in a Go resource server using the `common/auth.JWKSVerifier`
- `docs/r2-backup.md` — R2 backup setup and restore procedures
- `docs/deployment.md` — deployment: binary layout, systemd unit, env file

## Auth flow (direct API)

1. `POST /api/v1/auth/login` → receive `access_token` (JWT, 15 min) + `refresh_token` (opaque, 30-day sliding)
2. Send `Authorization: Bearer <access_token>` on every request
3. When access token has <60s remaining, call `POST /api/v1/auth/refresh` with the refresh token → receive a new pair
4. **Always persist the new refresh token immediately** — the old one is invalidated the moment refresh is called
5. On logout: `POST /api/v1/auth/logout` with the refresh token (or omit it to sign out all devices)

## OAuth 2.0 flow (PKCE)

1. Register an OAuth client at `/admin/oauth`
2. App redirects to `GET /oauth/authorize` with `client_id`, `redirect_uri`, `code_challenge` (S256), `state`
3. User logs in on the Identity server
4. Server redirects back with `?code=...&state=...`
5. App exchanges code at `POST /oauth/token` with `code_verifier` → receive tokens
6. Refresh via `POST /oauth/token` with `grant_type=refresh_token` **and `client_id`** — refresh tokens are bound to the issuing client (a token predating the binding is adopted on its next refresh), and a confidential client must authenticate here too

## Client Credentials flow (service-to-service)

Machine-to-machine auth — no user, no browser. A service authenticates with its own credentials.

1. Register an OAuth client at `/admin/oauth` with grant type `client_credentials` and a client secret
2. `POST /oauth/token` with `grant_type=client_credentials`, `Authorization: Basic base64(client_id:client_secret)`, optional `scope=read:users`
3. Receive `access_token` (JWT, 15 min), `token_type`, `expires_in`, `scope` — **no refresh token**
4. When token expires, re-authenticate with the same credentials (step 2)

JWT claims follow RFC 9068: `sub` = client_id, `client_id` (top-level), `jti`, `aud`, `scope` (space-delimited). No user claims.

Discovery: `GET /.well-known/oauth-authorization-server` (RFC 8414)
Introspection: `POST /oauth/introspect` with client auth + `token` parameter (RFC 7662)

## Passkey / WebAuthn flow

Passkeys let users sign in with biometrics (Touch ID, Face ID, Windows Hello) instead of a password.

1. User logs in with password, registers a passkey at `/admin/passkeys` (or is prompted after login)
2. Next login: `POST /api/v1/webauthn/login/begin` → receive challenge
3. Browser calls `navigator.credentials.get()` → user touches biometric
4. `POST /api/v1/webauthn/login/finish?challenge_id=...` with the assertion → receive `access_token` + `refresh_token`
5. Tokens work identically to password-based login — same refresh, same rotation, same theft detection

Passkeys also work on the server-rendered login pages (admin UI and OAuth authorize). The login page shows a "Sign in with passkey" button when the browser supports WebAuthn. After a password login, users without passkeys are prompted to register one.

See `docs/passkeys.md` for full API reference and integration guide.

## Token audience

A token's `aud` claim names the service it was minted for, and Identity enforces
it on the way in. Tokens from a direct `/api/v1/auth/login` carry no audience and
are usable here; tokens minted through the OAuth, device or claim-code grants
carry the requesting client's configured audience, and Identity rejects those
with `403 invalid_audience` (`RequireAudience` in `internal/auth/middleware.go`,
and an explicit `auth.AudienceAllowed` check on the three public bridges that
parse a token directly — `/admin/login/passkey`, `/oauth/authorize/passkey`,
`/oauth/device/passkey`). This is what stops a token delegated to a sibling
resource server being replayed against the Identity API.

The management routes are stricter still: `GET`/`POST /api/v1/users`,
`PUT`/`DELETE /api/v1/users/{id}` and `POST /admin/login/passkey` require a
token naming this server **and nothing else** (`RequireExclusiveAudience` /
`auth.AudienceExclusive`). A token delegated to sibling services is a bearer
credential at each of them and must not also administer Identity. An absent
`aud` — a direct `/api/v1/auth/login` — passes, since it was delegated nowhere.
`GET /api/v1/users/{id}` stays ordinary: it is a self-service read.

An OAuth client whose tokens are meant for Identity itself may register its
audience as either the issuer URL (`https://id.swee.net`) or the bare host
(`id.swee.net`) — Identity treats both as naming itself. Any other value is a
different service, and such a token is refused here.

`TokenClaims.Audience` and `ServiceTokenClaims.Audience` are `[]string` holding
the claim verbatim; test membership with `HasAudience`, never by comparing or
splitting strings.

A refresh re-reads the issuing client's registered `Audiences` rather than
replaying the set frozen at grant time, so editing a client's Audience reaches
live sessions within one access-token lifetime. Removing an audience is a
revocation; adding one needs no re-login. Direct-login tokens have no client and
keep what they were issued with.

## Device grant scope and claim codes

A device grant's `scope` is enforced, not just displayed. The scope the user
approves is embedded as the `scope` claim on the issued access token and is
carried on the refresh token, so it survives rotation rather than widening back
to full privilege on the first refresh.

Revoking a claim code at `/admin/claim-codes` stops the paired device two ways:
its next poll fails with `claim_code_revoked`, and the refresh tokens that claim
code already produced are revoked (`refresh_tokens.claim_code_id`, migration
008). A claim code binds to exactly one user, compare-and-swap, on first use.

Replaying an authorization code revokes the refresh tokens that code produced
(`refresh_tokens.auth_code_id`, migration 012), not just the second exchange —
RFC 6749 §4.1.2. Both the exchange and the replay are audited
(`oauth_code_exchanged`, `oauth_code_replayed`). A lost race is treated as a
replay: the server cannot tell which caller is the attacker.

The admin UI session cookie is revocable too. It carries a `session_epoch`
claim (migration 013) compared against the live user row on every request, so
bumping the column ends every outstanding admin session for that account with no
session table to keep. It is bumped on password change — including
`--reset-admin`, which goes through the same path — and on logout, which means
signing out of the admin UI signs out everywhere rather than merely asking the
browser to forget the cookie. A cookie predating the claim reads as epoch 0 and
keeps working until the first bump, so deploying this signs nobody out.

Changing a user's password revokes every refresh token they hold. Logout only
revokes tokens belonging to the caller. Refresh tokens from the OAuth, device
and claim-code grants are all bound to the issuing client.

`POST /api/v1/auth/refresh` authenticates no client, so it accepts direct-login
tokens and tokens from **public** clients (the device grant included — this is
the endpoint firmware uses) but refuses one issued to a **confidential** client
with `client_authentication_required`, since only `/oauth/token` can check a
client secret (#40). The refused token is not consumed. Public-client refreshes
here are logged, so who actually uses this path can be answered from traffic.

## Token rotation and theft detection

Every refresh rotates the token: old token is revoked, new pair issued. If a **previously-used** refresh token is ever presented again, the server assumes the token was stolen. It revokes the **entire token family** and returns `token_family_compromised`. The client must clear all tokens and show the login screen.

Each revoked refresh token records why (`refresh_tokens.revoked_reason`,
migration 014): `rotated`, `family_revoked`, `expired`, `logout`, `logout_all`,
`password_change`, `deactivated`, `claim_code_revoked`, `auth_code_replayed`.
The reason only changes what is *recorded* when a revoked token comes back.
`rotated`, `family_revoked` (it follows a theft, and the thief may hold it) and
`''` (revoked before migration 014) are audited as `token_family_compromised`.
Any other reason is audited as `refresh_token_revoked_reuse` (detail
`reason=…`): a client still holding a token it was deliberately signed out of,
not a thief. The client receives `token_family_compromised` and the family is
revoked either way. Revoke paths never overwrite an existing reason.
`RotateToken` refuses an expired token itself, revoking it as `expired` with no
replacement, so a device retrying it is not mistaken for a thief. Only
`refresh_token_revoked_reuse` is throttled, in memory (`reuseLimiter`): one full
record per family, then at most one summary per 10 minutes (`repeated=N
since=…`). Theft events are never throttled, so each replay keeps its own IP.

Token-endpoint and refresh audit events name the caller: IP, User-Agent (stored
as `device_hint`, capped at 200 bytes) and the client the token is bound to
(`service.RequestMeta`). The journal line prints `client=` and `device=` when
set. Every refusal at `/oauth/token` also logs one `oauth: token refused …`
line giving grant type, client, how it was named (`client_via`), auth method,
and which required fields were present (`fields=code:+,code_verifier:-`). It
logs presence only, never a value. Device polling's `authorization_pending` and
`slow_down` are not logged. Successful refreshes are not logged unless
`DEBUG_REFRESH_LOG` is on (see below). `docs/deployment.md` has the
`journalctl` queries.

Disabling or demoting an account takes effect **immediately** on the API, not just at access-token expiry: the `RequireAuth` middleware re-reads the user's live `IsActive`/`Role` from the database on every authenticated request (`RequireAuthWithStatus` in `internal/auth/middleware.go`, wired in `internal/handler/api/router.go`). A disabled user is rejected with `account_disabled`, and a demoted admin loses admin access on the next request. (Sibling resource servers that verify tokens via the published JWKS have no user database and keep the stateless behavior — their access tokens remain valid until expiry.)

## Role model

- `admin` — full access to all endpoints including user management and admin UI. The last active admin cannot be deleted, demoted, or deactivated (`cannot_delete_last_admin`) — otherwise the admin plane locks with no way back short of `--reset-admin` on the host.
- `user` — can call `/auth/*` and `GET /users/{own-id}` only

Role and scope are separate questions. `RequireAdmin` asks who the account is;
`RequireScope` asks what the presented token was narrowed to at consent. The
mutating user routes (`POST /users`, `PUT /users/{id}`, `DELETE /users/{id}`)
require both admin and the `admin:users` scope. A token carrying no scope claim
was never narrowed and is unrestricted, so direct logins and unscoped OAuth
grants are unaffected; a device approved for `scope=read:sensors` is refused
with `insufficient_scope` even when the account behind it is an admin.

Only these two values are accepted. Anything else is a `400 validation_error`
on create and update, rather than being coerced to `user` (which would quietly
produce an account with the wrong privileges) or stored verbatim (producing a
role that is neither admin nor user).

Admin UI credential fields — login, the new-user form, and the "confirm your
password" gate on destructive actions — are read from the POST body only, never
from the URL query.

## Error envelope

All API errors return the same shape (`/oauth/token` uses RFC 6749 format instead):

```json
{ "error": "snake_case_code", "message": "Human readable" }
```

Key error codes: `invalid_credentials`, `token_family_compromised`, `token_expired`, `invalid_refresh_token`, `account_disabled`, `forbidden`, `unknown_client`, `invalid_redirect_uri`, `invalid_auth_code`, `pkce_verification_failed`, `webauthn_not_enabled`, `webauthn_invalid_challenge`, `webauthn_verification_failed`, `webauthn_no_credentials`, `webauthn_credential_not_found`, `invalid_client`, `unauthorized_client`, `invalid_scope`, `insufficient_scope`, `invalid_audience`, `client_authentication_required`, `request_too_large`

## Running locally

```bash
# Zero config — generates JWT secret and admin password on first run
./bin/identity-server

# Or with explicit credentials for automation
ADMIN_USERNAME="admin" ADMIN_PASSWORD="<password>" ./bin/identity-server
```

Password length is 8–72 bytes (bcrypt's own limit); anything outside that is a
validation error rather than a 500. A rotated-out OAuth client secret keeps
working for 7 days, then stops.

Optional env vars: `IDENTITY_ENV` (`development`|`production`; unset means `development`, and any other value is a startup error rather than a silent downgrade), `PORT` (default 8181), `DB_PATH` (default `identity.db`), `JWT_SECRET` (overrides DB-managed secret), `CORS_ORIGINS` (comma-separated allowed origins for API CORS and WebAuthn), `TRUST_PROXY` (`cloudflare` to trust the `CF-Connecting-IP` header — only from a trusted source address), `TRUST_PROXY_CIDRS` (comma-separated CIDRs/IPs permitted to set that header; default is loopback plus the private ranges, which is what a Cloudflare Tunnel deployment sees, since `cloudflared` proxies to a local port), `RATE_LIMIT_DISABLED` (`1` to disable rate limiting in dev/test), `DEBUG_REFRESH_LOG` (`1` to log every refresh-token rotation and refused reuse with the last six characters of the tokens involved; off by default, switch it on in production with `./deploy/refresh-debug.sh on sweeney@garibaldi`), `RATE_LIMIT_ALLOWLIST` (comma-separated IPs/CIDRs that bypass rate limiting, matched after `TRUST_PROXY` resolution), `SITE_NAME` (human-readable name shown in UI, default `Identity`), `WEBAUTHN_RP_ID` (passkey domain, e.g. `example.com`; auto-configured as `localhost` in development), `WEBAUTHN_RP_ORIGINS` (comma-separated allowed WebAuthn origins; derived from RP ID if unset, merged with `CORS_ORIGINS`), `R2_*` for Cloudflare R2 backups, `BACKUP_SCHEDULE` (`daily`|`weekly`|`monthly`|`off`, default `daily`), `BACKUP_HOUR` (UTC hour 0–23, default `3`; `0` means midnight, not unset).

On first run without `ADMIN_PASSWORD`, the generated password is written to `initial-password.txt` in the working directory (not logged to stdout). Delete the file after reading. The file is written **before** the admin account is created, with `O_EXCL` and mode `0600`, replacing any leftover file or symlink at that path — so an account never exists whose password was never recorded, and the plaintext never lands in a world-readable file.

## Deploying

```bash
make deploy                              # Build + deploy to sweeney@garibaldi
./deploy/deploy.sh sweeney@garibaldi     # Same thing, explicit
```

Deploys versioned binaries to `/opt/identity/bin/` with a symlink, keeps last 3 versions. Fully non-interactive (uses passwordless `systemctl`).

## CLI commands

```
./identity-server --reset-admin             # Reset admin password (interactive)
./identity-server --rotate-jwt-key          # Rotate JWT signing key (zero-downtime)
./identity-server --clear-prev-jwt-key      # Remove previous key after rotation
./identity-server --list-backups            # List R2 backups
./identity-server --restore-backup [key]    # Restore from R2 backup
```

## Key implementation files

| Path | What it is |
|---|---|
| `internal/handler/api/` | HTTP handlers for all `/api/v1/*` routes |
| `internal/handler/oauth/` | OAuth `/oauth/authorize` and `/oauth/token` handlers |
| `internal/handler/admin/` | Server-rendered admin UI (`/admin/`) |
| `internal/service/auth_service.go` | Login, refresh, logout, authorize business logic |
| `internal/service/oauth_service.go` | OAuth PKCE flow orchestration |
| `internal/service/user_service.go` | User CRUD business logic |
| `internal/auth/jwt.go` | JWT mint/parse, supports previous-secret fallback |
| `internal/auth/middleware.go` | `RequireAuth` and `RequireAdmin` middleware |
| `common/auth/` | `JWKSVerifier` and token claim types — the only package in the `identity/common` module |
| `internal/secrets/` | DB-managed JWT signing keys and session secret (`Resolve`, `RotateJWT`, `ClearPrevJWT`) |
| `internal/store/token_store.go` | Token rotation with atomic TOCTOU-safe transaction |
| `internal/store/audit_store.go` | Audit event recording (also emits to stdout) |
| `internal/domain/oauth.go` | OAuth types, auth event constants, repository interfaces |
| `internal/domain/webauthn.go` | WebAuthn credential/challenge types and repository interfaces |
| `internal/auth/webauthn.go` | WebAuthn user adapter and library configuration |
| `internal/service/webauthn_service.go` | Passkey registration, login, credential management |
| `internal/handler/api/webauthn.go` | WebAuthn API endpoints (`/api/v1/webauthn/*`) |
| `internal/store/webauthn_credential_store.go` | WebAuthn credential persistence |
| `internal/store/webauthn_challenge_store.go` | WebAuthn challenge persistence (ephemeral) |
| `internal/handler/oauth/client_auth.go` | Client secret authentication (Basic + form body) |
| `internal/spec/openapi.yaml` | Identity OpenAPI 3.0 spec (served at `/openapi.json`) |
| `internal/spec/coverage_test.go` | Diffs router `DocumentedPaths()` against the spec — adding/removing a documented route without updating the spec fails CI |
| `.spectral.yml` | Spectral OpenAPI ruleset; `make lint-spec` / CI structurally validate the spec |
| `cmd/server/main.go` | Subcommand dispatcher (identity / legacy flags) |
| `cmd/server/identity.go` | Identity subcommand entrypoint and HTTP server |
| `cmd/server/secrets.go` | DB-managed JWT secret with rotation support |
| `cmd/server/backups.go` | `--list-backups` and `--restore-backup` |
| `github.com/sweeney/common` | External modules: `db` (SQLite + migrations ledger), `backup` (+ `backup/cli`), `web` (`apierr`, `httputil` — `ExtractClientIP`, `ratelimit`, `spec`) |
| `deploy/` | systemd unit, env template, install script |
| `examples/` | Four demo clients (server-side, SPA, BFF, passkey) |
| `scripts/e2e.sh` | End-to-end test suite (64 checks) |
| `scripts/e2e-webauthn.sh` | WebAuthn end-to-end test suite (33 checks) |
| `scripts/e2e-client-credentials.sh` | Client credentials end-to-end test suite (42 checks) |

## Releasing a new version of common/

The `common/` directory is a separate Go module (`github.com/sweeney/identity/common`)
holding only `auth`, the JWKS token verifier. It stays here because it changes
in lockstep with the token issuer in `internal/auth/jwt.go`. Consumers: config,
countinghouse, greenhouse, statehouse and mqttproxy.

The generic packages it used to hold (`db`, `backup`, `cli`, `apierr`,
`httputil`, `ratelimit`, `spec`) moved to `github.com/sweeney/common` as of
v0.7.0 and are released from that repo; `secrets` is now `internal/secrets`.

After changing anything in `common/`:

1. Commit and push to the identity repo.
2. Tag the new version from the repo root (the `common/` prefix is required
   by Go module proxy conventions):
   ```bash
   git tag common/v0.7.1
   git push origin common/v0.7.1
   ```
3. In each consumer, update the dependency:
   ```bash
   go get github.com/sweeney/identity/common@v0.7.1
   go mod tidy
   go test -race -count=1 ./...
   ```

Never make breaking changes to `common/` without bumping the minor version.
Consumers pin an exact version — they will not pick up changes until
explicitly updated.
