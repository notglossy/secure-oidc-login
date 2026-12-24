# Changelog

All notable changes to the Secure OIDC Login plugin will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Secure OIDC Login now runs only on single-site WordPress. Multisite activation is refused and existing Multisite installations stop handling sign-ins. Confirm another way to sign in before upgrading, then deactivate the plugin on the network or individual sites where it was enabled.
- ID tokens and back-channel logout tokens now require a nonempty string `kid` in the JWT header that matches the signing key's `kid` in the provider's JWKS.

### Security
- Direct discovery requests, manually entered authorization, token, userinfo and end session endpoints, the JWKS URI and the issuer now require HTTPS. If a provider URL or client credential fails validation, the plugin keeps the previous provider URLs, credentials and discovery metadata together and saves unrelated valid settings.
- Allowed Email Domains is now enforced on every sign-in, including for users already linked to an OIDC identity, before any WordPress user lookup or creation. A configured allowlist rejects missing email claims, and Require Verified Email still runs first when enabled. Review the list before narrowing it: linked administrators outside the allowed domains will also be blocked.
- Environment overrides now take effect at runtime for every displayed setting except Default Role and Refresh Buffer, including Disable Native Login and Require Verified Email. Overridden non-credential database settings remain preserved on save; environment-controlled client credentials are cleared from storage.
- Login starts are limited only until the fixed window ends, without an extra lockout. Callbacks count only after state and browser cookie validation, including attempts with bad authorization codes. Invalid back-channel logout requests no longer block valid logouts from the same IP.
- Trusted proxy mode now reads one configured header and counts `X-Forwarded-For` addresses from the right. Invalid header names or proxy counts trigger a log warning when the plugin falls back to the direct connection address.
- Automatic refresh now clears shared tokens and signs the account out of all WordPress sessions, including password sessions, when the IdP returns `invalid_grant`. With Enforce Token Rotation enabled, a refresh response missing a refresh token or returning the unchanged token is a policy failure handled the same way immediately, including on background shutdown refreshes, with no retry grace period. Temporary outages allow retries for up to one hour after access token expiry before sign-out.
- Sign-in redirects now include `Cache-Control: no-store` and use fixed messages. Only failures after callback state and browser cookie verification produce `Sign-in error` entries, with fixed reason codes instead of sensitive details.
- Sign-in diagnostics distinguish a missing issuer configuration from a WordPress account creation failure without logging the underlying error message.
- Sign-in logs now distinguish callback rate limits from a busy account session lock. The message shown to users is unchanged.

### Fixed
- Reset Identity Links now works with database drop-ins that omit `last_error`. If the plugin cannot verify the linked accounts or confirm cleanup, it stops before unlinking them. With those drop-ins, it reports success only after confirming that no links remain. (#107)
- An unknown `kid` or invalid signature now triggers one verification retry with fresh keys when the cooldown allows. All JWKS fetches share a site-wide 60-second cooldown, including requests with an empty cache and failed fetches. Cached keys remain usable during the cooldown.
- Signing out of one browser keeps shared tokens while other WordPress sessions remain, so those sessions still get refresh checks. Single Logout still sends the available `id_token_hint`.
- Last-session logout retries credential cleanup once after the response on supported hosts if a database error prevented the original cleanup. It never clears credentials that changed in the meantime.
- A late refresh response or simultaneous logout no longer overwrites or clears the tokens from a newer sign-in.
- Starting SSO before the plugin is fully configured returns you to the login page instead of showing an error, and does not interrupt normal password login.
- Only a malformed mapped `email` claim is rejected among profile values; other optional malformed profile values are ignored. Malformed UserInfo responses (non-object bodies or mismatched `sub`) are still rejected with a clear sign-in error. A UserInfo response containing only a matching subject identifier is still accepted when the other sign-in requirements are met.

### Upgrade notes
- Before upgrading, check that your provider includes a matching `kid` in ID tokens and, if enabled, back-channel logout tokens. If it is missing, configure the provider to include it or contact your provider before upgrading. Verify another way to sign in as an administrator. See [JWKS Caching and Key Rotation](README.md#jwks-caching-and-key-rotation).
- Before changing the issuer, even from HTTP to HTTPS, verify another way to sign in as an administrator. Follow [Changing Identity Provider](README.md#changing-identity-provider) to reset identity links **before** saving the new issuer or activating a changed `SECURE_OIDC_ISSUER`. The override takes effect immediately, without a settings save.
- Replace HTTP endpoints and issuer URLs with HTTPS. Existing stored and environment-provided HTTP values trigger an admin warning but do not block login. `SECURE_OIDC_ALLOW_INSECURE_DISCOVERY=true` permits HTTP for discovery (including direct requests) and manual configuration only for isolated testing.
- If `SECURE_OIDC_TRUST_PROXY_HEADERS` is enabled, check your proxy chain. `SECURE_OIDC_PROXY_HEADER` defaults to `X-Forwarded-For`; set `SECURE_OIDC_TRUSTED_PROXY_COUNT` to the number of trusted proxies appending addresses (default: 1). For `X-Real-IP` or `Client-IP`, explicitly select that header and make the proxy overwrite it. Both settings accept `wp-config.php` constants or environment variables.

## [1.5.0] - 2026-12-23

Security release with four fixes for login matching, native login blocking and token storage, plus a button for resetting identity links. Read the upgrade notes below before updating.

### Added
- "Reset Identity Links" button on the settings page, for linking accounts again after changing identity provider. It signs out every linked user except the administrator who runs it. On multisite it is limited to network administrators (#104)

### Security
- "Disable Native Login" now blocks normal account passwords over XML-RPC and any other API login. Only application passwords are let through. Regression in 1.4.0-beta (#102)
- Blocked logins get the same error whether or not the password was correct (#102)
- Subjects and email addresses must match exactly (email: apart from ASCII case) before a login resolves to an existing account. Database collations also ignored case, accents and trailing spaces (#103)
- `email_verified` only counts for the email address it was issued with, so the ID token can no longer vouch for a different address from the UserInfo response (#104)
- UserInfo responses without a `sub` claim are rejected, per OIDC Core §5.3.2 (#104)
- An account already linked to one identity is no longer relinked to another with the same email (#104)
- Links now include the issuer, so a `sub` value reused by another identity provider no longer opens the original user's account. Existing links gain their issuer at the user's next login (#104)
- Token encryption key now comes from `AUTH_KEY` and `AUTH_SALT` in `wp-config.php`. It previously came from a key WordPress stores in the database (#105)

### Upgrade notes
- Tokens stored by earlier versions can no longer be read. With automatic token refresh enabled, users sign in again once their current access token expires.
- With Single Logout enabled, users who were already signed in before the upgrade are signed out of WordPress only, not of the identity provider, the first time they log out. This stops once they have signed in again. On shared computers, have users sign out before you upgrade.
- Old tokens stay in the database until each user's next login. To remove them now, delete the `wp_usermeta` rows whose `meta_value` starts with `enc:v2:`.
- If your identity provider has a UserInfo endpoint, its response must include `sub`, or sign-ins are refused. Check this before you update.
- If you change identity provider, or your provider changes its issuer URL or issues new `sub` values, existing links must be reset with the new "Reset Identity Links" button. See "Changing Identity Provider" in the README.

## [1.4.0] - 2026-10-10

Stable release of 1.4.0. No code changes since 1.4.0-beta; see the 1.4.0-beta notes below for the full list of changes since 1.3.1.

## [1.4.0-beta] - 2026-09-03

Beta release with OIDC Back-Channel Logout, hardened discovery/callback validation, indexed lookups, off-render token refresh, and a round of small robustness fixes.

### Added
- Back-channel logout support (OIDC Back-Channel Logout 1.0): the IdP can terminate WordPress sessions server-to-server via `/secure-oidc-login/v1/backchannel-logout`, with full logout token validation and single-use `jti` replay protection (#70, #93)
- `max_age` request parameter with `auth_time` claim verification (OIDC Core 3.1.3.7 step 13) via the new "Max Authentication Age" setting (#70)
- `prompt` setting (`login`/`consent`/`select_account`) and `login_hint` passthrough on the login initiation URL (#70)
- `secure_oidc_login_auth_params` filter for IdP-specific authorization request parameters (security-critical parameters cannot be overridden) (#70)
- "Remember Users" login setting and `secure_oidc_login_remember_user` filter to control the persistent 14-day auth cookie (previously always enabled) (#70)
- `client_id` parameter on RP-initiated logout requests per OIDC RP-Initiated Logout 1.0 (#70)

### Changed
- Interactive IdP HTTP timeouts (discovery, token exchange, JWKS, userinfo, refresh) are now 10 s by default and tunable via `SECURE_OIDC_HTTP_TIMEOUT` (5–30 s) (#99)
- Rate limiter now preserves the original window end on increment (fixed window) and decides expiry from `started` rather than lingering transients; legacy plain-integer counters migrate to a fresh window (#100)
- Setting description for "Disable Native Login" now clarifies that REST/XML-RPC application passwords keep working (#95)

### Performance
- Automatic token refresh no longer blocks page render: a token inside the refresh buffer is refreshed on the `shutdown` hook after the page has been generated. Under PHP-FPM and LiteSpeed the connection is handed back to the client first; on other SAPIs the response content is already complete. Only a fully expired token is refreshed synchronously (#98)
- User lookups by OIDC subject and IdP session ID (every SSO login and back-channel logout) are now served by the `wp_usermeta` `meta_key` index via hash-in-key rows (`oidc_subject_idx_{sha256(sub)}` / `oidc_sid_idx_{sha256(sid)}`) instead of scanning meta values; legacy rows keep working via a read fallback and are indexed lazily (#97)

### Security
- Bind the OIDC `state` to the initiating browser via an `HttpOnly` cookie, preventing login-CSRF / forced-login (session fixation); on HTTPS the cookie now uses the `__Host-` prefix (`__Host-secure_oidc_state`) so a subdomain or sibling path can never shadow it (#64, #92)
- Validate the discovery document `issuer` against the discovery URL (OIDC Discovery 1.0 §4.3) and require HTTPS on all advertised endpoints (#69)
- Validate the RFC 9207 `iss` authorization response parameter on the callback; required when the IdP advertises support during discovery (IdP mix-up defense) (#69)
- Form-urlencode `client_id`/`client_secret` in HTTP Basic credentials per RFC 6749 §2.3.1 (#69)
- Drop JWKS keys with an unknown `kty` instead of assigning them the JWT header algorithm (#69)
- Require `iat` and `exp` claims in ID tokens (Firebase JWT only enforces them when present) per OIDC Core §2 / §3.1.3.7 (#88)
- Pass error *codes* (e.g. `token_validation_failed`) — not free-text IdP/`WP_Error` detail — through login redirects; `display_login_errors()` renders only mapped translatable messages while full detail goes to `error_log` (#90)
- `jti` replay cache is now durable (non-autoloaded `oidc_bcl_jti_*` options with atomic `INSERT IGNORE`, not evictable transients), with a bounded opportunistic sweep (1 % of validations, `LIMIT 100`) so a persistent object cache cannot silently reopen the replay window (#93)
- Strict boolean parsing for env-var overrides via `OIDC_Env::get_bool()` (`true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`); unrecognized values log a warning and fall back to the stored setting instead of silently disabling the feature (#89)

### Fixed
- Serialize automatic token refresh with a per-user lock so parallel requests cannot replay a rotated refresh token (which rotation-enforcing IdPs treat as reuse and may revoke the session) (#69)
- Validate refresh token responses (`access_token` presence, Bearer `token_type`) in the client like the login-time token exchange; `exchange_code()` also now rejects scalar JSON bodies (#69, #100)
- Build IdP authorization and end-session URLs with `?`/`&` awareness so endpoints that already contain a query string (e.g. Azure AD B2C `?p=...`) are not corrupted (#84)
- Back-channel logout rate limiting now counts only failed token validations, so legitimate bulk revocation from the IdP is never throttled (#86)
- Fail gracefully when state-scoped transients (`oidc_code_verifier_*`, `oidc_nonce_*`) expire mid-callback: redirect with a "Login session expired" error instead of an uncaught `TypeError`/500 (#87)
- Preserve `WP_User` already authenticated at `authenticate` priority 20 (application passwords) when "Disable Native Login" is enabled (priority 30); REST API, XML-RPC, Jetpack and mobile-app auth keep working (#95)
- `oidc_created` user-meta fast-path now handles the `false`-on-unchanged read-back the same way `oidc_subject` already did via `OIDC_User_Index` (#100)

## [1.3.1] - 2026-04-19

### Security
- Use JWT alg-appropriate hash for `at_hash` and `c_hash` validation (#54)
- Prevent `client_secret` leakage in admin form and preserve on empty submission (#58)
- Validate `azp` claim whenever present, not only on multi-audience tokens (#59)

### Fixed
- Return `WP_Error` for empty input in `encrypt()` and `decrypt_if_needed()` (#55)
- Unslash OIDC callback `$_GET` parameters before sanitization (#57)
- Fix CSS escaping and mismatched HTML tags on the login page (#60)

### Changed
- Remove remaining legacy OpenSSL v1 encryption decrypt path; v1 tokens now trigger re-authentication (#56)
- Consolidate callback URL generation to `Secure_OIDC_Login::get_callback_url()` (#61)
- Remove unused OIDC value object classes (#62)

## [1.3.0] - 2026-03-18

### Fixed
- Validate `id_token` during token refresh per OIDC Core Section 12.2 (#52)

### Changed
- Removed legacy OpenSSL v1 encryption backward compatibility (#53)
- Improved code documentation

## [1.2.0] - 2026-02-07

### Added
- `at_hash` claim validation to prevent token substitution attacks (#48)
- OIDC `acr_values` support with optional enforcement (#41)
- Environment variable support for `SECURE_OIDC_TRUST_PROXY_HEADERS` (#45)

### Security
- Mandatory issuer validation in ID token verification (#46)
- JWT algorithm allowlist to prevent algorithm confusion attacks (#43)
- Sub claim validation between ID token and UserInfo per OIDC spec §5.3.4 (#42)
- Removed runtime filter from `get_setting()` to reduce attack surface (#47)
- Enforced required `token_type` with case-insensitive comparison (#49)

### Fixed
- Invalidate `alloptions` object cache when plugin settings are saved (#51)
- Mask IP addresses in log output for GDPR/privacy compliance (#50)

### Changed
- License changed from GPL v3 to GPL v2 or later (#44)

## [1.1.0] - 2026-02-02

### Added
- Configurable `token_endpoint_auth_method` setting with two options: `client_secret_basic` (default, credentials in Authorization header) and `client_secret_post` (credentials in POST body)
- New `render_radio_field()` admin UI method for radio button settings
- New environment variable `SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD` to override the auth method setting

### Changed
- `client_id` is no longer included in the POST body when using `client_secret_basic`, per RFC 6749 section 2.3.1

## [1.0.0] - 2026-01-24

First stable release. Comprehensive security audit completed with no critical or high-severity vulnerabilities found.

### Security
- **[Low]** Fixed missing `wp_unslash()` on `$_GET['page']` in admin notices check
- **[Low]** Added `autocomplete="new-password"` to client secret field when unsafe mode is enabled to reduce browser cache exposure

### Added
- New environment variable `SECURE_OIDC_STATE_TTL` (60-600 seconds, default: 300) to configure state/nonce parameter expiration

### Changed
- Enhanced README documentation for reverse proxy security considerations

## [0.6.0-beta] - 2026-01-24

### Security
- **[High]** Added IP-based rate limiting to all authentication endpoints (login, callback, discovery)
- **[High]** Migrated all HTTP requests to `wp_safe_remote_get/post` for comprehensive SSRF protection
- **[Medium]** Reduced default JWT clock skew tolerance from 5 minutes to 15 seconds

### Added
- New `OIDC_Rate_Limiter` class using WordPress transients (follows core patterns like `check_comment_flood_db()`)
- Rate limiting returns HTTP 429 (Too Many Requests) with informative error messages
- Security event logging for rate limit events (lockouts, blocked requests)
- New environment variable `SECURE_OIDC_RATE_LIMIT_ATTEMPTS` (1-100, default: 10)
- New environment variable `SECURE_OIDC_RATE_LIMIT_WINDOW` (60-3600 seconds, default: 300)
- New environment variable `SECURE_OIDC_RATE_LIMIT_LOCKOUT` (60-86400 seconds, default: 900)
- New environment variable `SECURE_OIDC_JWT_LEEWAY` (1-600 seconds, default: 15) for JWT clock skew tolerance
- New constant `SECURE_OIDC_TRUST_PROXY_HEADERS` for reverse proxy/load balancer deployments
- Reverse proxy support checks `X-Real-IP`, `X-Forwarded-For`, and `Client-IP` headers

### Changed
- Discovery endpoint now uses `wp_safe_remote_get()` with WordPress's built-in `wp_http_validate_url()` validation
- Token endpoint now uses `wp_safe_remote_post()` for SSRF protection
- JWKS endpoint now uses `wp_safe_remote_get()` for SSRF protection
- Userinfo endpoint now uses `wp_safe_remote_get()` for SSRF protection
- Removed custom DNS resolution (`gethostbyname()`) in favor of WordPress's built-in SSRF protection
- Improved error messages for SSRF-blocked requests with guidance for intranet IdPs
- Rate limits automatically clear on successful authentication

### Removed
- `SECURE_OIDC_ALLOW_LOCAL_DISCOVERY_URLS` environment variable (use `http_request_host_is_external` filter instead)

## [0.5.0-beta] - 2026-01-18

### Security
- **[Critical]** Emergency bypass now requires environment variable `SECURE_OIDC_ENABLE_EMERGENCY_BYPASS=true` to function (disabled by default)
- **[High]** Token encryption now fails authentication if encryption fails instead of degrading to plaintext storage
- **[High]** Added inline security warning when email verification is disabled in settings
- **[Medium]** Removed legacy plaintext token support - users with old tokens must re-authenticate
- **[Medium]** Added SSRF protection to discovery endpoint with URL validation
- **[Low]** Added logging for JWKS cache HMAC verification failures to detect salt rotation or tampering

### Added
- New environment variable `SECURE_OIDC_ENABLE_EMERGENCY_BYPASS` to control emergency bypass availability
- New environment variable `SECURE_OIDC_ALLOW_LOCAL_DISCOVERY_URLS` to allow internal IPs for discovery (intranet deployments)
- New environment variable `SECURE_OIDC_ALLOW_INSECURE_DISCOVERY` to allow HTTP discovery URLs (testing only)

### Changed
- Token encryption is now mandatory - authentication fails if Sodium encryption is unavailable
- Discovery endpoint now requires HTTPS by default and blocks internal/private IP addresses
- Plaintext tokens in database will now cause decryption errors (users must re-authenticate)

### Breaking Changes
- Emergency bypass (`?native=1`) is disabled by default - set `SECURE_OIDC_ENABLE_EMERGENCY_BYPASS=true` to enable
- Users with plaintext tokens stored before encryption was enabled must log in again
- Discovery endpoint blocks internal IPs and HTTP by default (use environment variables to override for intranet deployments)

## [0.4.0-beta] - 2026-01-18

### Changed
- **Cryptography improvement** - Migrated token encryption from OpenSSL to libsodium (Sodium) for better security and modern PHP integration
- Added comprehensive type declarations to all class properties and method parameters (PHP 8.1+ feature)

### Improved
- Enhanced code quality and IDE support through proper type hints

## [0.3.1-beta] - 2026-01-04

### Fixed
- Fixed blank page issue occurring after IdP redirect (#17, #19)
- Added validation of IdP response content-types before decoding JSON (#18)
- Corrected content-type header handling for PHPSTAN compliance

## [0.3.0-beta] - 2026-01-04

### Security
- **[Critical]** Token encryption - OIDC tokens (ID tokens and refresh tokens) are now encrypted at rest using AES-256-CBC encryption
- **[Critical]** Open redirect prevention - Fixed open redirect vulnerability in OIDC callback handler
- **[High]** JWKS cache poisoning mitigation - Reduced JWKS cache duration from 1 hour to 15 minutes
- **[High]** CSRF protection enhancement - Added explicit nonce validation to settings form
- **[High]** XSS prevention - Added sanitization to redirect_to parameter before validation

### Fixed
- Fixed emergency bypass (`?native=1`) not working when submitting login form via POST

### Changed
- Added GitHub Action workflow for automated PHP quality checks (PHPStan level 6, PHPCS)

## [0.2.0-beta] - 2026-01-03

### Added
- OIDC-only login mode with ability to disable native WordPress login
- Emergency bypass via `?native=1` URL parameter
- Multi-layer protection (frontend CSS + backend authentication blocking)
- Safety checks to prevent activation if OIDC not properly configured
- Admin warnings for misconfiguration

### Fixed
- Fixed error message in OIDC-only mode that created a navigation loop

## [0.1.0-beta] - 2026-01-03

### Added
- Initial beta release
- OIDC Authorization Code Flow with PKCE implementation
- Auto-discovery support for IdP endpoints
- User provisioning with configurable claim mapping
- Single logout support
- Environment variable configuration support
- Flexible email verification
- PHPStan level 6 compliance

[Unreleased]: https://github.com/notglossy/secure-oidc-login/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/notglossy/secure-oidc-login/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/notglossy/secure-oidc-login/compare/v1.4.0-beta...v1.4.0
[1.4.0-beta]: https://github.com/notglossy/secure-oidc-login/compare/v1.3.1...v1.4.0-beta
[1.3.1]: https://github.com/notglossy/secure-oidc-login/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/notglossy/secure-oidc-login/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/notglossy/secure-oidc-login/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/notglossy/secure-oidc-login/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/notglossy/secure-oidc-login/compare/v0.6.0-beta...v1.0.0
[0.6.0-beta]: https://github.com/notglossy/secure-oidc-login/compare/v0.5.0-beta...v0.6.0-beta
[0.5.0-beta]: https://github.com/notglossy/secure-oidc-login/compare/v0.4.0-beta...v0.5.0-beta
[0.4.0-beta]: https://github.com/notglossy/secure-oidc-login/compare/v0.3.1-beta...v0.4.0-beta
[0.3.1-beta]: https://github.com/notglossy/secure-oidc-login/compare/v0.3.0-beta...v0.3.1-beta
[0.3.0-beta]: https://github.com/notglossy/secure-oidc-login/compare/v0.2.0-beta...v0.3.0-beta
[0.2.0-beta]: https://github.com/notglossy/secure-oidc-login/compare/v0.1.0-beta...v0.2.0-beta
[0.1.0-beta]: https://github.com/notglossy/secure-oidc-login/releases/tag/v0.1.0-beta
