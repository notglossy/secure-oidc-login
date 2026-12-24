# Secure OIDC Login

[![CI](https://github.com/notglossy/secure-oidc-login/actions/workflows/php-quality.yml/badge.svg)](https://github.com/notglossy/secure-oidc-login/actions/workflows/php-quality.yml)
[![codecov](https://codecov.io/gh/notglossy/secure-oidc-login/branch/main/graph/badge.svg)](https://codecov.io/gh/notglossy/secure-oidc-login)
[![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-777BB4.svg)](https://php.net/)
[![License: GPL v2+](https://img.shields.io/badge/License-GPL%20v2%2B-blue.svg)](https://www.gnu.org/licenses/old-licenses/gpl-2.0)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/notglossy/secure-oidc-login)

A secure OpenID Connect (OIDC) authentication plugin for WordPress that allows users to authenticate using any OIDC-compliant identity provider (IdP).

## Features

- **Standard OIDC Support**: Works with any OIDC-compliant identity provider (Keycloak, Okta, Auth0, Azure AD, Google, etc.)
- **Auto-Discovery**: Automatically configure endpoints using the IdP's discovery URL
- **PKCE Support**: Implements Proof Key for Code Exchange for enhanced security
- **User Provisioning**: Automatically create WordPress users on first login
- **Claim Mapping**: Configurable mapping of OIDC claims to WordPress user fields
- **Email Domain Filtering**: Restrict authentication to specific email domains for multi-tenant scenarios
- **Single Logout**: Optional logout from IdP when logging out of WordPress
- **Secure by Default**: Uses state parameter for CSRF protection and validates all tokens
- **Rate Limiting**: Limits login starts, callbacks and discovery requests by IP address
- **SSRF Protection**: All HTTP requests use WordPress's safe remote functions to prevent server-side request forgery

## Requirements

- WordPress 5.8 or higher, single-site only
- PHP 8.1 or higher
- HTTPS enabled (required for secure authentication)
- Composer (for development and building)

## Installation

WordPress Multisite is not supported. Secure OIDC Login cannot be activated on a network or an individual site in a network.

**Upgrading a Multisite installation:** Confirm that administrators can sign in without this plugin before upgrading. After the update, the plugin does not run, even if WordPress still lists it as active. OIDC sign-in stops and the plugin no longer blocks native WordPress login. Deactivate it wherever it was enabled. Existing settings, identity links and sessions are not removed automatically. Review linked accounts and revoke any sessions you do not recognize.

### Option 1: Install Pre-built Package

1. Download the latest release zip file
2. In WordPress admin, go to **Plugins > Add New > Upload Plugin**
3. Choose the downloaded zip file and click **Install Now**
4. Click **Activate Plugin**
5. Go to **Settings > OIDC Auth** to configure the plugin

### Option 2: Install from Source

1. Clone this repository or download the source files
2. Run `./package.sh` to build the plugin package (see Building section below)
3. Upload the generated zip file from the `build/` directory
4. Follow steps 2-5 from Option 1

### Option 3: Manual Installation

1. Download or clone the plugin source files
2. Install production dependencies: `composer install --no-dev`
3. Upload the `secure-oidc-login` folder to `/wp-content/plugins/`
4. Activate the plugin through the 'Plugins' menu in WordPress
5. Go to **Settings > OIDC Auth** to configure the plugin

## Building the Plugin

This plugin uses Composer for dependency management. To create a distributable package:

### Prerequisites

- PHP 8.1 or higher
- [Composer](https://getcomposer.org/)
- `zip` command-line utility

### Build Instructions

1. Clone or download this repository
2. Run the packaging script:
   ```bash
   ./package.sh
   ```

The script will:
- Install production dependencies via Composer
- Copy all necessary plugin files to a build directory
- Exclude development files (tests, configs, etc.)
- Create a zip file in the `build/` directory named `secure-oidc-login-{version}.zip`
- Restore development dependencies

The generated zip file is ready for distribution or installation on any WordPress site.

### What's Included in the Package

- Plugin PHP files (`secure-oidc-login.php`, `includes/`)
- Production dependencies (`vendor/` with firebase/php-jwt)
- Documentation (`README.md`)

### What's Excluded from the Package

- Development dependencies (PHPStan, PHPCS, etc.)
- Configuration files (phpstan.neon, phpcs.xml, composer.json)
- IDE settings (.vscode/, .editorconfig)
- Git repository (.git/)
- Build artifacts and cache files

## Configuration

### Identity Provider Setup

Before configuring the plugin, you need to register your WordPress site as a client/application in your identity provider:

1. **Redirect URI**: Use the callback URL shown on the plugin settings page:
   ```
   https://your-wordpress-site.com/?oidc_callback=1
   ```

2. **Grant Type**: Authorization Code

3. **Scopes**: At minimum, request `openid email profile`

### Plugin Settings

Navigate to **Settings > OIDC Auth** in your WordPress admin panel.

#### Identity Provider Settings

| Setting | Description | Required |
|---------|-------------|----------|
| Discovery URL | Your IdP's `.well-known/openid-configuration` URL. Click "Discover" to auto-populate endpoints. | No |
| Client ID | The client ID from your IdP | Yes |
| Client Secret | The client secret from your IdP (for confidential clients) | No |
| Token Endpoint Auth Method | How client credentials are sent to the token endpoint: `client_secret_basic` (Authorization header, default) or `client_secret_post` (POST body) | No |
| Authorization Endpoint | URL for the authorization endpoint | Yes |
| Token Endpoint | URL for the token endpoint | Yes |
| Userinfo Endpoint | URL for the userinfo endpoint | No |
| End Session Endpoint | URL for logout/end session | No |
| JWKS URI | URL of the IdP's public signing keys | Yes |
| Issuer | Expected issuer value for token validation | Yes |
| Scope | OAuth scopes to request (default: `openid email profile`) | No |
| Max Authentication Age | Maximum seconds since the user last authenticated at the IdP (`max_age` request parameter). When set, the ID token `auth_time` claim is required and verified. 0 disables. | No |
| Prompt | OIDC `prompt` parameter: provider default, `login` (always re-prompt for credentials), `consent`, or `select_account` | No |

Use HTTPS for the discovery URL (including direct discovery requests), the authorization, token, userinfo and end session endpoints, the JWKS URI and the issuer. Optional URLs may be left blank.

If a provider URL or client credential fails validation when you save, the settings page identifies the error and keeps the previous provider URLs, credentials and discovery metadata together. Other valid settings still save.

**Upgrading:** Existing HTTP values and HTTP environment overrides trigger an admin warning, not a login block. If the issuer changes, first verify another way to sign in as an administrator. Then follow [Changing Identity Provider](#changing-identity-provider) to reset identity links **before** saving the new issuer or activating a changed `SECURE_OIDC_ISSUER`. The override takes effect immediately, without a settings save. Once you have completed any required reset, replace HTTP values with HTTPS at their source.

**Testing only:** `SECURE_OIDC_ALLOW_INSECURE_DISCOVERY=true` permits HTTP for discovery (including direct requests) and manual configuration. Never use it in production: HTTP can expose credentials or let someone replace signing keys.

#### Login Settings

| Setting | Description |
|---------|-------------|
| Login Button Text | Text displayed on the SSO login button |
| Enable Single Logout | When enabled, logging out of WordPress also logs out of the IdP |
| Enable Back-Channel Logout | End WordPress sessions when the IdP reports a logout (OIDC Back-Channel Logout 1.0). Register `<site>/?rest_route=/secure-oidc-login/v1/backchannel-logout` (shown on the settings page) as the back-channel logout URI at your IdP. |
| Remember Users | Keep users logged in with WordPress's persistent 14-day cookie (default). Disable to use a session cookie that expires when the browser closes, aligning the WordPress session more closely with the IdP session. Also filterable via `secure_oidc_login_remember_user`. |

### Automatic Token Refresh and Logout

WordPress sessions for one account share the tokens from its latest OIDC sign-in. Signing out in one browser keeps those tokens while another WordPress session remains, so refresh checks can continue. With **Single Logout** enabled, the plugin still sends the available ID token as `id_token_hint` to the IdP.

If a temporary database error prevents credential cleanup on the last sign-out, supported hosts (PHP-FPM and LiteSpeed) try once more after sending the response. The retry leaves credentials alone if another session exists, the stored credentials changed, or cleanup cannot be verified. It is not queued for later requests.

If you sign in again while a refresh is in progress, the plugin ignores the old refresh response. A rejection of the previous token cannot sign you out of the new session.

With **Enable Auto Token Refresh** turned on:

- If the IdP rejects a refresh with `invalid_grant`, the plugin clears the tokens and ends **all WordPress sessions for that account**, including password logins. Revoking the latest IdP session can therefore sign the user out everywhere, even when the refresh runs in the background.
- If **Enforce Token Rotation** is enabled and a refresh response omits a new refresh token or returns the unchanged one, the plugin treats this policy failure like `invalid_grant` rather than an outage: it immediately clears the tokens and ends **all WordPress sessions for that account**, even when the refresh runs in the background at shutdown. There is no one-hour retry grace period.
- During a temporary outage (such as a timeout or HTTP 503), the plugin keeps sessions and tokens for retries for up to **one hour after the access token expires**. If refresh still fails after that deadline, the user is signed out across sessions.

### Back-Channel Logout

When enabled, the IdP can terminate WordPress sessions directly (server-to-server) when the user's IdP session ends, without waiting for a token refresh or cookie expiry. Invalid requests from the same IP do not block a valid logout.

The endpoint validates the signed logout token per OIDC Back-Channel Logout 1.0 §2.6 (signature against the JWKS, `iss`, `aud`, `events`, `sub`/`sid`, no `nonce`) with single-use `jti` replay protection, then destroys all WordPress sessions for the matched user and clears their stored tokens.

### JWKS Caching and Key Rotation

ID tokens and back-channel logout tokens must include a nonempty string `kid` (key ID) in the JWT header. It must match the `kid` of the signing key in the IdP's JWKS, even if the IdP publishes only one key.

**Before upgrading**, confirm that your IdP includes a matching `kid` in both token types you use. If it does not, configure the IdP to include it or contact your provider before upgrading. Verify another way to sign in as an administrator, since the plugin rejects tokens without a matching `kid`.

Signing keys are normally cached for 15 minutes. If the cached keys do not include the token's `kid` or signature verification fails, the plugin fetches fresh keys and retries verification once when the cooldown allows.

Each JWKS fetch starts a **site-wide 60-second cooldown**, even when the cache is empty or the fetch fails. During the cooldown, the plugin can still verify tokens with cached keys but cannot fetch new keys.

### Login Hints

A login link can pre-fill the IdP's identifier field by adding `login_hint` to the initiation URL:

```text
https://example.com/wp-login.php?oidc_login=1&login_hint=user@example.com
```

Developers can add IdP-specific authorization request parameters with the `secure_oidc_login_auth_params` filter; security-critical parameters (state, nonce, PKCE, redirect URI) cannot be overridden.

#### User Settings

| Setting | Description |
|---------|-------------|
| Create Users | Automatically create WordPress users for new OIDC users |
| Default Role | WordPress role assigned to new users |
| Require Verified Email | Require the identity provider to verify email addresses before linking/creating accounts. Enabled by default for security. Disable only for trusted IdPs. |
| Allowed Email Domains | Comma-separated list of allowed email domains (e.g., `example.com,subsidiary.com`). Leave empty to allow all domains. Supports wildcards like `*.example.com` for subdomains. |
| Username Claim | OIDC claim to use for WordPress username (default: `preferred_username`) |
| Email Claim | OIDC claim for email address (default: `email`) |
| First Name Claim | OIDC claim for first name (default: `given_name`) |
| Last Name Claim | OIDC claim for last name (default: `family_name`) |

### Email Domain Filtering

Email domain filtering provides an additional layer of access control for multi-tenant scenarios where multiple organizations share the same identity provider.

#### Use Cases

- **Subsidiary Control**: Allow only employees from specific subsidiaries (e.g., `example.com,subsidiary.com`)
- **Vendor Access**: Restrict vendor portal access to approved vendor domains
- **Department Isolation**: Limit access to specific departments using subdomain wildcards (e.g., `*.hr.example.com`)
- **Multi-tenant IdP**: Filter users when multiple tenants authenticate through the same IdP

#### Configuration

**Allow all domains (default):**
Leave the "Allowed Email Domains" field empty.

**Single domain:**
```
example.com
```
Only users with `@example.com` email addresses can authenticate.

**Multiple domains:**
```
example.com,subsidiary.com,partner.org
```
Users from any of these domains can authenticate.

**Wildcard subdomains:**
```
*.example.com
```
Matches both the base domain (`user@example.com`) and all subdomains (`user@dept.example.com`, `user@hr.subsidiary.example.com`, etc.).

**Mixed configuration:**
```
example.com,*.subsidiary.com,partner.org
```
Allows `@example.com`, any subdomain of `subsidiary.com`, and `@partner.org`.

#### Behavior

- **Empty configuration**: No filtering (all domains allowed)
- **Every sign-in**: The gate applies to returning users already linked to an OIDC identity as well as to first-time account linking and creation
- **Email required**: When at least one allowed domain is configured, a missing or empty email claim rejects sign-in
- **Verification first**: With **Require Verified Email** enabled, the IdP must verify the email before the domain is checked; this also applies to already linked users
- **Validation timing**: Email verification and domain checks run before any WordPress user lookup or creation
- **Case-insensitive**: `Example.COM` and `example.com` are treated identically
- **Error message**: Users from blocked domains see: "Your email domain (blocked.com) is not authorized to access this site. Please contact your administrator."

#### Security Considerations

- Domain filtering is an **additional layer** beyond email verification, not a replacement
- Validation happens **server-side** and cannot be bypassed
- Wildcards only work at the **subdomain level** (`*.example.com`), not TLD level (`example.*`)
- Use the `SECURE_OIDC_ALLOWED_EMAIL_DOMAINS` environment variable to lock down domains in production without database access

> **Warning:** Narrowing the allowed domains can immediately block users who are already linked, including administrators. Before changing the list, confirm that each administrator's current IdP email is present, verified when required, and in an allowed domain. Keep a tested emergency login path available before enabling or tightening this restriction.

### Using Environment Variables

For enhanced security in production environments, you can override sensitive settings using environment variables instead of storing them in the WordPress database. This is particularly useful for containerized deployments and follows 12-factor app methodology.

#### Supported Environment Variables

Every displayed setting can be overridden at runtime except **Default Role** and **Refresh Buffer**. In particular, `SECURE_OIDC_DEFAULT_ROLE` and `SECURE_OIDC_TOKEN_REFRESH_BUFFER` are not supported.

**Identity Provider and Authentication:**

| Variable | Overridden setting |
|----------|--------------------|
| `SECURE_OIDC_DISCOVERY_URL` | Discovery URL (pre-populates the editable discovery field) |
| `SECURE_OIDC_CLIENT_ID` | Client ID |
| `SECURE_OIDC_CLIENT_SECRET` | Client Secret |
| `SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD` | Token Endpoint Auth Method (`client_secret_basic` or `client_secret_post`) |
| `SECURE_OIDC_AUTHORIZATION_ENDPOINT` | Authorization Endpoint |
| `SECURE_OIDC_TOKEN_ENDPOINT` | Token Endpoint |
| `SECURE_OIDC_USERINFO_ENDPOINT` | Userinfo Endpoint |
| `SECURE_OIDC_END_SESSION_ENDPOINT` | End Session Endpoint |
| `SECURE_OIDC_JWKS_URI` | JWKS URI |
| `SECURE_OIDC_ISSUER` | Overrides the expected issuer immediately, without a settings save. Follow [Changing Identity Provider](#changing-identity-provider) before activating a different issuer. |
| `SECURE_OIDC_SCOPE` | Scope |
| `SECURE_OIDC_ACR_VALUES` | ACR Values |
| `SECURE_OIDC_ENFORCE_ACR` | Enforce ACR |
| `SECURE_OIDC_MAX_AGE` | Max Authentication Age |
| `SECURE_OIDC_PROMPT` | Prompt |

**Login and Token Management:**

| Variable | Overridden setting |
|----------|--------------------|
| `SECURE_OIDC_LOGIN_BUTTON_TEXT` | Login Button Text |
| `SECURE_OIDC_ENABLE_SINGLE_LOGOUT` | Enable Single Logout |
| `SECURE_OIDC_ENABLE_BACKCHANNEL_LOGOUT` | Enable Back-Channel Logout |
| `SECURE_OIDC_DISABLE_NATIVE_LOGIN` | Disable Native Login |
| `SECURE_OIDC_REMEMBER_USER` | Remember Users |
| `SECURE_OIDC_ENABLE_AUTO_TOKEN_REFRESH` | Enable Auto Token Refresh |
| `SECURE_OIDC_ENFORCE_REFRESH_TOKEN_ROTATION` | Enforce Token Rotation |

**User Provisioning and Access Control:**

| Variable | Overridden setting |
|----------|--------------------|
| `SECURE_OIDC_CREATE_USERS` | Create Users |
| `SECURE_OIDC_REQUIRE_VERIFIED_EMAIL` | Require Verified Email |
| `SECURE_OIDC_USERNAME_CLAIM` | Username Claim |
| `SECURE_OIDC_EMAIL_CLAIM` | Email Claim |
| `SECURE_OIDC_FIRST_NAME_CLAIM` | First Name Claim |
| `SECURE_OIDC_LAST_NAME_CLAIM` | Last Name Claim |
| `SECURE_OIDC_ALLOWED_EMAIL_DOMAINS` | Allowed Email Domains (comma-separated list) |

**Operational and Security Controls:**

| Variable | Purpose |
|----------|---------|
| `SECURE_OIDC_RATE_LIMIT_ATTEMPTS` | Maximum attempts per window (1–100, default: 10) |
| `SECURE_OIDC_RATE_LIMIT_WINDOW` | Rate-limit window in seconds (60–3600, default: 300) |
| `SECURE_OIDC_RATE_LIMIT_LOCKOUT` | Callback and discovery lockout in seconds (60–86400, default: 900); does not apply to login starts |
| `SECURE_OIDC_JWT_LEEWAY` | JWT clock-skew tolerance in seconds (1–600, default: 15) |
| `SECURE_OIDC_HTTP_TIMEOUT` | Timeout for IdP HTTP requests in seconds (5–30, default: 10) |
| `SECURE_OIDC_STATE_TTL` | State/nonce expiration in seconds (60–600, default: 300) |
| `SECURE_OIDC_TRUST_PROXY_HEADERS` | Use a trusted proxy's client IP header for rate limiting (default: false) |
| `SECURE_OIDC_PROXY_HEADER` | One trusted header: `X-Forwarded-For` (default), `X-Real-IP` or `Client-IP` |
| `SECURE_OIDC_TRUSTED_PROXY_COUNT` | Position from the right in `X-Forwarded-For` (default: 1, the rightmost address) |
| `SECURE_OIDC_ALLOW_UNSAFE` | Permit storing client credentials in the database (disabled by default) |
| `SECURE_OIDC_ALLOW_INSECURE_DISCOVERY` | Permit HTTP for discovery (including direct requests), manually entered endpoints, JWKS URI and issuer for isolated testing only (default: false) |
| `SECURE_OIDC_ENABLE_EMERGENCY_BYPASS` | Enable the `?native=1` emergency native-login bypass (disabled by default) |

Boolean environment overrides accept `true`/`false`, `1`/`0`, `yes`/`no`, and `on`/`off` (case-insensitive). An unrecognized boolean value is ignored and the stored setting remains effective.

> **Security Warning:** Setting `SECURE_OIDC_REQUIRE_VERIFIED_EMAIL=false` disables a protection against account takeover through unverified email addresses. Use it only with a trusted IdP that cannot provide email verification claims; the settings page displays the same warning as when the stored setting is disabled. Setting `SECURE_OIDC_DISABLE_NATIVE_LOGIN=true` also takes effect at runtime, so verify OIDC and an emergency access path before enabling it.

#### Setting Environment Variables

**On your server:**

```bash
export SECURE_OIDC_CLIENT_ID="your-client-id"
export SECURE_OIDC_CLIENT_SECRET="your-client-secret"
export SECURE_OIDC_DISCOVERY_URL="https://your-idp.com/.well-known/openid-configuration"
export SECURE_OIDC_ALLOWED_EMAIL_DOMAINS="example.com,subsidiary.com"
```

**Using .env file (with a WordPress .env loader):**

```
SECURE_OIDC_CLIENT_ID=your-client-id
SECURE_OIDC_CLIENT_SECRET=your-client-secret
SECURE_OIDC_DISCOVERY_URL=https://your-idp.com/.well-known/openid-configuration
SECURE_OIDC_ALLOWED_EMAIL_DOMAINS=example.com,subsidiary.com
```

**Using Docker (docker-compose.yml):**

```yaml
services:
  wordpress:
    environment:
      SECURE_OIDC_CLIENT_ID: "your-client-id"
      SECURE_OIDC_CLIENT_SECRET: "your-client-secret"
      SECURE_OIDC_DISCOVERY_URL: "https://your-idp.com/.well-known/openid-configuration"
      SECURE_OIDC_ALLOWED_EMAIL_DOMAINS: "example.com,subsidiary.com"
```

**Using Kubernetes ConfigMap/Secret:**

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: oidc-credentials
type: Opaque
stringData:
  SECURE_OIDC_CLIENT_ID: your-client-id
  SECURE_OIDC_CLIENT_SECRET: your-client-secret
```

#### Admin UI Behavior

When environment variables are set:

- **Overrides are effective at runtime**, not merely displayed in the admin interface. Every supported displayed setting uses its environment value, including **Disable Native Login** and **Require Verified Email**.
- **Overridden fields are identified** with the controlling environment variable. Boolean checkboxes reflect recognized environment values; an invalid boolean does not disable the stored setting.
- **Stored settings are preserved**: Saving the form does not replace an overridden non-credential database value, which becomes effective again if its environment variable is removed. **Default Role** and **Refresh Buffer** remain database-only settings.
- **Client credentials are the exception**: Client ID and Client Secret fields are disabled when overridden, and saving the form clears their stored database values rather than retaining credentials alongside the environment configuration.
- **Discovery URL is pre-populated** from its environment variable but remains editable, allowing you to modify it before clicking **Discover**.

#### Advantages of Using Environment Variables

- **Enhanced Security**: Secrets are not stored in the WordPress database
- **Container-Friendly**: Compatible with Docker, Kubernetes, and other containerized deployments
- **Infrastructure as Code**: Works seamlessly with secrets management systems (AWS Secrets Manager, HashiCorp Vault, etc.)
- **12-Factor Compliance**: Follows best practices for modern web applications
- **Easy Rotation**: Update credentials without modifying database or code

### Rate Limiting

Rate limits apply per IP address. People using the same office network, VPN or proxy may share a limit.

#### Default Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| Attempts | 10 | Maximum attempts per window |
| Window | 5 minutes | Fixed window starting with the first counted request |
| Lockout | 15 minutes | Additional block for callbacks and discovery only |

#### Customizing Rate Limits

Configure via environment variables:

```bash
# Allow 5 attempts per 2 minutes; lock out callbacks and discovery for 30 minutes
export SECURE_OIDC_RATE_LIMIT_ATTEMPTS=5
export SECURE_OIDC_RATE_LIMIT_WINDOW=120
export SECURE_OIDC_RATE_LIMIT_LOCKOUT=1800
```

#### How Requests Count

- **Login initiation** (`?oidc_login=1`): Excess starts are blocked only until the current window ends. There is no additional lockout.
- **Callback** (`?oidc_callback=1`): Only callbacks with a valid `state` and matching browser cookie count. The check happens before token exchange, so attempts with a bad authorization code still count.
- **Discovery** (`/wp-json/secure-oidc-login/v1/discover`): Excess requests trigger the configured lockout.
- **Back-channel logout**: A valid logout token is processed even after repeated invalid tokens from the same IP.

### Reverse Proxy / Load Balancer Configuration

By default, rate limiting uses the address that connects to WordPress. Enable header trust only if requests can reach WordPress **only through trusted proxies**. Otherwise clients can supply their own address and bypass the limit.

**Upgrading with header trust enabled:** The plugin now reads one header, not the first available header. Check which header your proxy writes and how many trusted proxies append addresses. Sites with multiple proxies or only `X-Real-IP` or `Client-IP` must adjust the settings below or visitors may share one limit.

Set these options as `wp-config.php` constants or environment variables. For example, with two trusted proxies that each append the address they received the request from:

```php
// wp-config.php
define( 'SECURE_OIDC_TRUST_PROXY_HEADERS', true );
define( 'SECURE_OIDC_PROXY_HEADER', 'X-Forwarded-For' );
define( 'SECURE_OIDC_TRUSTED_PROXY_COUNT', 2 );
```

Or equivalently:

```bash
SECURE_OIDC_TRUST_PROXY_HEADERS=true
SECURE_OIDC_PROXY_HEADER=X-Forwarded-For
SECURE_OIDC_TRUSTED_PROXY_COUNT=2
```

- **`X-Forwarded-For` (default):** Count from the right. `SECURE_OIDC_TRUSTED_PROXY_COUNT=1` (default) selects the rightmost address. For `client, proxy1` behind two appending proxies, `2` selects `client`. Count only trusted entries; counting too far left can select an address supplied by the visitor.
- **`X-Real-IP` or `Client-IP`:** Set `SECURE_OIDC_PROXY_HEADER` to the exact header your proxy writes. The proxy **must overwrite** any incoming value with the verified client IP on every request. The proxy count does not apply to these single-address headers.

If the selected header name or applicable proxy count is invalid, the plugin logs a warning and falls back to the direct connection address. Visitors behind the same proxy may then share one limit. After changing the settings, check that clients with different IP addresses no longer share a limit.

## Provider-Specific Configuration

### Keycloak

1. Create a new client in your Keycloak realm
2. Set **Client Protocol** to `openid-connect`
3. Set **Access Type** to `confidential` or `public`
4. Add your WordPress callback URL to **Valid Redirect URIs**
5. Discovery URL: `https://your-keycloak.com/realms/your-realm/.well-known/openid-configuration`

### Azure AD / Entra ID

1. Register a new application in Azure Portal
2. Add a Web platform with your callback URL
3. Create a client secret (for confidential clients)
4. Discovery URL: `https://login.microsoftonline.com/{tenant-id}/v2.0/.well-known/openid-configuration`

### Okta

1. Create a new OIDC Web Application
2. Set the Sign-in redirect URI to your callback URL
3. Discovery URL: `https://your-domain.okta.com/.well-known/openid-configuration`

### Auth0

1. Create a new Regular Web Application
2. Add your callback URL to Allowed Callback URLs
3. Discovery URL: `https://your-domain.auth0.com/.well-known/openid-configuration`

### Google

1. Create OAuth 2.0 credentials in Google Cloud Console
2. Add your callback URL to Authorized redirect URIs
3. Discovery URL: `https://accounts.google.com/.well-known/openid-configuration`

## Hooks and Filters

### Actions

```php
// Fired when a new user is created via OIDC
do_action('secure_oidc_login_user_created', $user_id, $claims);

// Fired when an existing user is updated via OIDC
do_action('secure_oidc_login_user_updated', $user_id, $claims);
```

### Example: Assign Role Based on Claims

```php
add_action('secure_oidc_login_user_created', function($user_id, $claims) {
    // Check for admin group in claims
    if (isset($claims['groups']) && in_array('admins', $claims['groups'])) {
        $user = get_user_by('ID', $user_id);
        $user->set_role('administrator');
    }
}, 10, 2);
```

## Changing Identity Provider

Each WordPress account is linked to one identity, using the `sub` claim and the issuer URL of your identity provider. A sign-in with the same email but a different `sub` or issuer is refused, because email addresses can be reassigned to someone else.

If you move to a new provider, or yours changes its issuer URL or starts issuing new `sub` values, reset the links so users can be linked again by verified email:

1. Verify another way to sign in as an administrator. Pick a quiet time, prepare the new settings without activating them, and stay signed in to WordPress as an administrator.
2. Click **Reset Identity Links** at the bottom of **Settings > OIDC Auth**. Everyone who is linked is signed out, except you.
3. Immediately after the reset, save the new provider's settings or activate the changed `SECURE_OIDC_ISSUER`. The override takes effect without a settings save.
4. Check that **Linked accounts** is 0. If someone signed in through the old provider in the meantime, reset again.
5. Test the new sign-in in a private window before you sign out.

Always reset links before the issuer changes. Links made by version 1.4.0 or earlier have no issuer until that user next signs in. Until then, a new provider that reuses a `sub` value from the old one could sign someone in to the wrong account.

> **Warning:** If you skip the reset, existing users, administrators included, may not be able to sign in with SSO. With "Disable Native Login" enabled, you would then need WP-CLI or the emergency bypass to get back in.

Before you reset:

- Keep **Require Verified Email** enabled, and confirm that the new provider sends `email_verified`. Without it, anyone who enters a matching email address at the provider can claim the account.
- Check that WordPress email addresses are up to date. The plugin does not sync them from the provider, so a user whose address differs is not matched to their existing account.
- The reset cannot be undone.
- Accounts that are not linked stay signed in, and application passwords keep working.

With WP-CLI, reset one user with:

```bash
wp user meta delete <user> oidc_subject
```

This does not sign the user out. To do that as well, run `wp user session destroy <user> --all`.

## Security Considerations

- **Always use HTTPS** in production
- The plugin implements PKCE (Proof Key for Code Exchange) for enhanced security
- State parameter is used to prevent CSRF attacks
- JWT verification is handled by the firebase/php-jwt library
- Tokens are validated for issuer, audience, and expiration
- **Email verification** is required by default before linking/creating accounts - disable only for trusted IdPs
- Client secrets are stored in the WordPress database (consider using environment variables for sensitive deployments)
- Environment variables can be used to keep credentials out of the database entirely
- **Rate limiting** applies to login starts, browser-bound callbacks and discovery, not valid back-channel logouts
- Sign-in redirects are sent with `Cache-Control: no-store` so browsers and proxies do not cache them, and diagnostic logs for failed sign-ins record only fixed reason codes (never tokens, claim values or personal data)
- **SSRF protection** via `wp_safe_remote_get/post` blocks requests to internal IPs and non-standard ports
- For intranet identity providers, use the `http_request_host_is_external` WordPress filter
- **Object-cache note:** rate limiting uses transients, which a persistent object cache (memcached, some Redis configs) may evict under memory pressure before their expiry. On cache-backed sites, rate limiting is best-effort — signature verification, nonce binding, and PKCE do not depend on it. The back-channel logout jti replay cache is stored as database options and is not affected by cache eviction.

## Troubleshooting

### Common Issues

1. **"Invalid state parameter"**: This usually means the authentication took too long (>5 minutes by default) or cookies are not being preserved. Check your browser's cookie settings. You can increase the timeout using `SECURE_OIDC_STATE_TTL` (60-600 seconds).

2. **"Token exchange failed"**: Verify your client ID and secret are correct, and that the callback URL matches exactly what's configured in your IdP.

3. **Account not found with automatic creation disabled**: When no linked WordPress account matches and "Create Users" is disabled, sign-in fails with the generic message "Sign-in failed while creating or updating your account" (`oidc_error=user_provisioning_failed`, logged with reason `creation_disabled`). Enable "Create Users" in the plugin settings, or manually create the user in WordPress first.

4. **"Your email domain is not authorized"**: The user's email domain is not in the allowed list. Check the "Allowed Email Domains" setting or `SECURE_OIDC_ALLOWED_EMAIL_DOMAINS` environment variable. Wildcards like `*.example.com` can be used to allow all subdomains.

5. **Login button not appearing**: Ensure Client ID and Authorization Endpoint are configured. If someone starts SSO before setup is complete, they are returned to the login page and can still sign in with a WordPress password.

6. **"Too many login attempts"**: For login starts, wait until the current window ends (at most 5 minutes by default). Callback lockouts last 15 minutes by default. If unrelated visitors share a limit, check your [proxy settings](#reverse-proxy--load-balancer-configuration).

7. **"Discovery URL was blocked for security reasons"**: The IdP URL points to a private IP or uses a non-standard port. For intranet IdPs, add a filter:
   ```php
   add_filter('http_request_host_is_external', function($external, $host) {
       if ($host === 'idp.internal.company.com') {
           return true;
       }
       return $external;
   }, 10, 2);
   ```

8. **Clean error after returning from the identity provider**: A malformed `email` claim or invalid UserInfo response was rejected. Only a malformed mapped `email` value is rejected among profile fields; other optional malformed profile values (such as a non-string `name`) are ignored. A malformed UserInfo response (including a non-object body or mismatched `sub`) is still rejected. Check that the provider returns `email` as a valid email string and UserInfo as a JSON object with a matching `sub`. A UserInfo response with only a matching `sub` claim is accepted as long as the other sign-in requirements (such as email availability or an allowed email domain) are met.

### Debug Mode

To enable debug logging, add this to your `wp-config.php`:

```php
define('WP_DEBUG', true);
define('WP_DEBUG_LOG', true);
```

Then check `/wp-content/debug.log` for OIDC-related messages.

After the callback's `state` and browser cookie have been verified, a failed callback logs `Sign-in error [general_code] reason=reason_code`. The general code identifies the stage (such as `idp_error`, `token_validation_failed` or `user_provisioning_failed`); the reason narrows down the cause:

- `creation_disabled`: no linked account matched and "Create Users" is disabled.
- `user_insert_failed`: WordPress could not create the account.
- `email_unverified`: Require Verified Email is enabled and the email is not verified.
- `oidc_account_already_linked`: the resolved account is already linked to a different OIDC identity.
- `oidc_invalid_claim`: a claim failed validation, such as a malformed mapped `email` value.
- `missing_configuration`: the plugin has no issuer configured for ID token validation.
- `token_expired`, `invalid_issuer`, `invalid_audience`, `missing_kid`: ID token expiry, issuer mismatch, audience mismatch, or a missing/empty JWT `kid` header.
- `oidc_acr_missing` / `oidc_acr_mismatch` and `oidc_auth_time_missing` / `oidc_auth_time_exceeded`: the `acr` or `auth_time` requirements (such as Max Authentication Age) were not met.
- `callback_rate_limited`: browser-verified sign-in callbacks from the same IP exceeded the attempt limit. Check whether users share an IP through a proxy or VPN.
- `session_lock_busy`: another operation held the WordPress account's session lock. Retry sign-in; if it recurs, investigate overlapping sign-in, sign-out or session maintenance.
- Provider OAuth error codes returned by the identity provider, such as `login_required`, `invalid_scope` or `access_denied`, when allowlisted.
- `unknown` or `unknown_error`: an unrecognised or unmapped cause; other allowlisted codes may also appear.

Login initiation failures and callbacks that fail the state or cookie check do not produce `Sign-in error` entries. Sign-in redirects use `Cache-Control: no-store`. On failure, only the general error code is sent to the login page, which displays a fixed message.

## Dependencies

This plugin uses the following open-source libraries:

- [firebase/php-jwt](https://github.com/firebase/php-jwt) - JWT verification and validation

## License

GPL v2 or later

## Contributing

Contributions are welcome! Please submit pull requests or open issues on the project repository.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for a detailed history of changes.
