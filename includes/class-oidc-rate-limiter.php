<?php
declare(strict_types=1);
/**
 * Rate limiter for OIDC authentication endpoints.
 *
 * Implements rate limiting using WordPress transients, similar to
 * WordPress core's comment flood and email check rate limiting.
 *
 * @package Secure_OIDC_Login
 * @since 0.7.0
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Rate limiter using WordPress transients.
 *
 * Provides defense against brute force attacks by limiting the number
 * of authentication attempts from a single IP address within a time window.
 *
 * Implementation follows WordPress core patterns:
 * - Similar to check_comment_flood_db() for comment spam prevention
 * - Similar to wp-mail.php email check rate limiting
 * - Uses transients for storage (auto-cleanup on expiration; best-effort
 *   under object-cache eviction — see the SECURITY NOTE below)
 *
 * SECURITY NOTE: on sites with a persistent object cache (memcached, some
 * Redis configurations), transients live in the cache and can be evicted
 * under memory pressure before their TTL, resetting counters or ending
 * lockouts early. Rate limiting is therefore best-effort on cache-backed
 * sites; it is a defense-in-depth measure, not the primary control
 * (signature verification, nonce binding, and PKCE do not depend on it).
 */
class OIDC_Rate_Limiter {
	/**
	 * Maximum attempts allowed within the time window.
	 *
	 * Can be overridden via SECURE_OIDC_RATE_LIMIT_ATTEMPTS environment variable.
	 *
	 * @var int
	 */
	private int $max_attempts;

	/**
	 * Time window in seconds for rate limiting.
	 *
	 * Can be overridden via SECURE_OIDC_RATE_LIMIT_WINDOW environment variable.
	 *
	 * @var int
	 */
	private int $time_window;

	/**
	 * Lockout duration in seconds after max attempts exceeded.
	 *
	 * Can be overridden via SECURE_OIDC_RATE_LIMIT_LOCKOUT environment variable.
	 *
	 * @var int
	 */
	private int $lockout_duration;

	/**
	 * Constructor - Initialize rate limiting configuration.
	 *
	 * Defaults:
	 * - 10 attempts per 5 minutes (similar to typical login rate limits)
	 * - 15 minute lockout after exceeding limit, except for login starts
	 *
	 * Can be configured via environment variables:
	 * - SECURE_OIDC_RATE_LIMIT_ATTEMPTS (1-100)
	 * - SECURE_OIDC_RATE_LIMIT_WINDOW (60-3600 seconds)
	 * - SECURE_OIDC_RATE_LIMIT_LOCKOUT (60-86400 seconds)
	 */
	public function __construct() {
		// Default: 10 attempts
		$this->max_attempts = OIDC_Env::get_int( 'SECURE_OIDC_RATE_LIMIT_ATTEMPTS', 10, 1, 100 );

		// Default: 5 minutes
		$this->time_window = OIDC_Env::get_int( 'SECURE_OIDC_RATE_LIMIT_WINDOW', 5 * MINUTE_IN_SECONDS, MINUTE_IN_SECONDS, HOUR_IN_SECONDS );

		// Default: 15 minutes
		$this->lockout_duration = OIDC_Env::get_int( 'SECURE_OIDC_RATE_LIMIT_LOCKOUT', 15 * MINUTE_IN_SECONDS, MINUTE_IN_SECONDS, DAY_IN_SECONDS );
	}

	/**
	 * Check if the current request should be rate limited.
	 *
	 * SECURITY: Uses IP-based tracking to prevent distributed attacks from
	 * bypassing rate limits via multiple user accounts.
	 *
	 * @param string $action Unique identifier for the action being rate limited (e.g., 'callback', 'login').
	 * @return bool True if rate limit exceeded, false otherwise.
	 */
	public function is_rate_limited( string $action ): bool {
		$ip_address = $this->get_client_ip();

		// Login starts are limited only within their original window, even after an upgrade.
		if ( 'login' !== $action && get_transient( $this->get_lockout_key( $action, $ip_address ) ) ) {
			$this->log_rate_limit_event( $action, $ip_address, 'blocked_during_lockout' );
			return true;
		}

		// Check current attempt count within the fixed window.
		$state = $this->get_attempt_state( $action, $ip_address );

		if ( null === $state ) {
			// No previous attempts or window expired
			return false;
		}

		if ( $state['count'] >= $this->max_attempts ) {
			if ( 'login' === $action ) {
				$this->log_rate_limit_event( $action, $ip_address, 'window_exhausted', $state['count'] );
				return true;
			}

			// Exceeded max attempts - initiate lockout
			$this->lockout( $action, $ip_address );
			$this->log_rate_limit_event( $action, $ip_address, 'lockout_initiated', $state['count'] );
			return true;
		}

		// Within limits
		return false;
	}

	/**
	 * Record an attempt for rate limiting.
	 *
	 * Should be called for each authentication attempt, successful or not.
	 *
	 * Uses a fixed window: the stored state carries the window start time and
	 * increments preserve the original window end (the transient TTL is set to
	 * the remaining window, not a fresh full window), so a slow trickle of
	 * attempts cannot slide the window forward and accumulate indefinitely.
	 *
	 * NOTE: the transients API offers no atomic increment, so concurrent
	 * record_attempt() calls can undercount by one and fail open slightly.
	 * The window-start bookkeeping still bounds the impact to a single fixed
	 * window.
	 *
	 * @param string $action Unique identifier for the action.
	 */
	public function record_attempt( string $action ): void {
		$ip_address   = $this->get_client_ip();
		$attempts_key = $this->get_attempts_key( $action, $ip_address );
		$state        = $this->get_attempt_state( $action, $ip_address ) ?? array(
			'count'   => 0,
			'started' => time(),
		);

		// Increment within the current window, preserving its original end.
		++$state['count'];
		$remaining = $this->time_window - ( time() - $state['started'] );
		set_transient( $attempts_key, $state, max( 1, $remaining ) );
	}

	/**
	 * Returns the current fixed-window attempt state, or null when no live window exists.
	 *
	 * @param string $action     Action identifier.
	 * @param string $ip_address IP address.
	 * @return array{count: int, started: int}|null Attempt state, or null when no live window exists.
	 */
	private function get_attempt_state( string $action, string $ip_address ): ?array {
		$attempts_key = $this->get_attempts_key( $action, $ip_address );
		$raw          = get_transient( $attempts_key );

		// Legacy integer counters migrate to a fresh window starting now.
		if ( is_int( $raw ) ) {
			return $raw > 0 ? array(
				'count'   => $raw,
				'started' => time(),
			) : null;
		}

		if ( ! is_array( $raw ) || ! isset( $raw['count'], $raw['started'] ) ) {
			return null;
		}

		$count   = (int) $raw['count'];
		$started = (int) $raw['started'];

		if ( $count <= 0 || $started <= 0 || $started > time() || time() - $started >= $this->time_window ) {
			return null;
		}

		return array(
			'count'   => $count,
			'started' => $started,
		);
	}

	/**
	 * Clear rate limit for an IP address (e.g., after successful authentication).
	 *
	 * @param string $action     Unique identifier for the action.
	 * @param string $ip_address Optional. IP address to clear. Defaults to current client IP.
	 */
	public function clear_limit( string $action, string $ip_address = '' ): void {
		if ( empty( $ip_address ) ) {
			$ip_address = $this->get_client_ip();
		}

		$attempts_key = $this->get_attempts_key( $action, $ip_address );
		$lockout_key  = $this->get_lockout_key( $action, $ip_address );

		delete_transient( $attempts_key );
		delete_transient( $lockout_key );
	}

	/**
	 * Initiate lockout for an IP address.
	 *
	 * @param string $action     Action being locked out.
	 * @param string $ip_address IP address to lock out.
	 */
	private function lockout( string $action, string $ip_address ): void {
		$lockout_key = $this->get_lockout_key( $action, $ip_address );
		set_transient( $lockout_key, time(), $this->lockout_duration );

		// Also clear the attempts counter to start fresh after lockout
		$attempts_key = $this->get_attempts_key( $action, $ip_address );
		delete_transient( $attempts_key );
	}

	/**
	 * Read a proxy setting, giving explicit wp-config.php values precedence.
	 *
	 * @param string $name          Configuration key.
	 * @param mixed  $default_value Value when unset.
	 * @return mixed
	 */
	private static function proxy_setting( string $name, mixed $default_value ): mixed {
		if ( defined( $name ) ) {
			return constant( $name );
		}

		$value = getenv( $name );
		return false === $value ? $default_value : $value;
	}

	/**
	 * Warn once per hour about invalid proxy configuration, never its value.
	 *
	 * @param string $setting Name of the invalid setting.
	 */
	private static function warn_invalid_proxy_setting( string $setting ): void {
		if ( false === get_transient( 'oidc_proxy_config_warning' ) ) {
			error_log( '[Secure OIDC Login] Invalid ' . $setting . ' configuration; ignoring proxy headers for rate limiting and falling back to REMOTE_ADDR.' );
			set_transient( 'oidc_proxy_config_warning', 1, HOUR_IN_SECONDS );
		}
	}

	/**
	 * Resolve only the header the trusted proxy is configured to set.
	 *
	 * @return string|null Valid client IP, or null to use the direct peer.
	 */
	private function get_proxy_ip(): ?string {
		$name   = self::proxy_setting( 'SECURE_OIDC_PROXY_HEADER', 'X-Forwarded-For' );
		$header = match ( is_string( $name ) ? strtolower( trim( $name ) ) : '' ) {
			'x-forwarded-for' => 'HTTP_X_FORWARDED_FOR',
			'x-real-ip'       => 'HTTP_X_REAL_IP',
			'client-ip'       => 'HTTP_CLIENT_IP',
			default           => null,
		};
		if ( null === $header ) {
			self::warn_invalid_proxy_setting( 'SECURE_OIDC_PROXY_HEADER' );
			return null;
		}

		// Validate configuration independently of any client-supplied header.
		$count = null;
		if ( 'HTTP_X_FORWARDED_FOR' === $header ) {
			$raw   = self::proxy_setting( 'SECURE_OIDC_TRUSTED_PROXY_COUNT', 1 );
			$count = is_int( $raw ) || is_string( $raw ) ? filter_var( $raw, FILTER_VALIDATE_INT ) : false;
			if ( false === $count || $count < 1 ) {
				self::warn_invalid_proxy_setting( 'SECURE_OIDC_TRUSTED_PROXY_COUNT' );
				return null;
			}
		}

		if ( ! isset( $_SERVER[ $header ] ) || ! is_string( $_SERVER[ $header ] ) ) {
			return null;
		}

		// Validate exact IP literals below; text sanitization could remove delimiters or repair invalid input.
		$value = wp_unslash( $_SERVER[ $header ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( null === $count ) {
			$ip = filter_var( trim( $value, " \t" ), FILTER_VALIDATE_IP );
			return false === $ip ? null : $ip;
		}

		// Each trusted hop appends its peer. Never walk into the client-supplied prefix.
		$chain = explode( ',', $value );
		if ( count( $chain ) < $count ) {
			return null;
		}
		for ( $hop = 0; $hop < $count; ++$hop ) {
			$ip = trim( array_pop( $chain ), " \t" );
			if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return null;
			}
		}
		return $ip;
	}

	/**
	 * Get the client IP address.
	 *
	 * SECURITY: Checks for proxied requests but validates headers to prevent spoofing.
	 * Only trusts proxy headers if WordPress is behind a known reverse proxy.
	 *
	 * @return string IP address.
	 */
	private function get_client_ip(): string {
		$ip = '';

		// Standard REMOTE_ADDR (most reliable)
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$remote_addr = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
			// Match the proxy-header path: only accept a syntactically valid IP, so a
			// non-IP value (e.g. a UNIX socket path on some SAPIs) cannot become a
			// rate-limit key. Invalid values fall through to a proxy header or 0.0.0.0.
			if ( filter_var( $remote_addr, FILTER_VALIDATE_IP ) ) {
				$ip = $remote_addr;
			}
		}

		if ( filter_var( self::proxy_setting( 'SECURE_OIDC_TRUST_PROXY_HEADERS', false ), FILTER_VALIDATE_BOOLEAN ) ) {
			$ip = $this->get_proxy_ip() ?? $ip;
		}

		// Fallback if no valid IP found
		if ( empty( $ip ) ) {
			// No usable client IP: invalid/empty REMOTE_ADDR and no trusted proxy header.
			// Warn admins — all such requests share one rate-limit key, which fails safe
			// (over-limiting) but signals a server/proxy misconfiguration worth fixing.
			// Throttle to once per hour: get_client_ip() runs on every rate-limit
			// operation, so an unthrottled warning would flood the log while a server
			// stays misconfigured.
			if ( false === get_transient( 'oidc_ip_resolve_warning' ) ) {
				error_log( '[Secure OIDC Login] Could not determine client IP for rate limiting; falling back to 0.0.0.0. Check the server REMOTE_ADDR / reverse-proxy configuration.' );
				set_transient( 'oidc_ip_resolve_warning', 1, HOUR_IN_SECONDS );
			}
			$ip = '0.0.0.0';
		}

		return sanitize_text_field( $ip );
	}

	/**
	 * Get transient key for attempt tracking.
	 *
	 * @param string $action     Action identifier.
	 * @param string $ip_address IP address.
	 * @return string Transient key.
	 */
	private function get_attempts_key( string $action, string $ip_address ): string {
		// Hash IP to keep transient key length reasonable and add privacy
		$ip_hash = hash( 'sha256', $ip_address . wp_salt( 'nonce' ) );
		return 'oidc_attempts_' . $action . '_' . substr( $ip_hash, 0, 16 );
	}

	/**
	 * Get transient key for lockout tracking.
	 *
	 * @param string $action     Action identifier.
	 * @param string $ip_address IP address.
	 * @return string Transient key.
	 */
	private function get_lockout_key( string $action, string $ip_address ): string {
		// Hash IP to keep transient key length reasonable and add privacy
		$ip_hash = hash( 'sha256', $ip_address . wp_salt( 'nonce' ) );
		return 'oidc_lockout_' . $action . '_' . substr( $ip_hash, 0, 16 );
	}

	/**
	 * Mask an IP address for privacy-compliant logging.
	 *
	 * Truncates the last octet (IPv4) or last group (IPv6) to anonymize
	 * the specific host while preserving subnet-level information for debugging.
	 *
	 * @param string $ip IP address to mask.
	 * @return string Masked IP address, or 'unknown' if invalid.
	 */
	public static function mask_ip( string $ip ): string {
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return preg_replace( '/\.\d+$/', '.xxx', $ip );
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return preg_replace( '/:[^:]*$/', ':xxxx', $ip );
		}
		return 'unknown';
	}

	/**
	 * Log rate limiting events for security auditing.
	 *
	 * @param string $action     Action being rate limited.
	 * @param string $ip_address IP address.
	 * @param string $event      Event type.
	 * @param int    $attempts   Optional. Number of attempts.
	 */
	private function log_rate_limit_event( string $action, string $ip_address, string $event, int $attempts = 0 ): void {
		$message = sprintf(
			'Rate limit %s for action "%s" from IP %s',
			$event,
			$action,
			self::mask_ip( $ip_address )
		);

		if ( $attempts > 0 ) {
			$message .= sprintf( ' (%d attempts)', $attempts );
		}

		error_log( '[Secure OIDC Login] ' . $message );
	}

	/**
	 * Get remaining attempts before lockout.
	 *
	 * Useful for displaying to users or in headers.
	 *
	 * @param string $action Action identifier.
	 * @return int Remaining attempts (0 if locked out).
	 */
	public function get_remaining_attempts( string $action ): int {
		$ip_address = $this->get_client_ip();
		if ( 'login' !== $action && get_transient( $this->get_lockout_key( $action, $ip_address ) ) ) {
			return 0;
		}

		$state = $this->get_attempt_state( $action, $ip_address );
		if ( null === $state ) {
			return $this->max_attempts;
		}

		$remaining = $this->max_attempts - $state['count'];
		return max( 0, $remaining );
	}

	/**
	 * Get lockout expiration time.
	 *
	 * @param string $action Action identifier.
	 * @return int|false Timestamp when lockout expires, or false if not locked out.
	 */
	public function get_lockout_expiry( string $action ) {
		$ip_address = $this->get_client_ip();
		if ( 'login' === $action ) {
			$state = $this->get_attempt_state( $action, $ip_address );
			return null !== $state && $state['count'] >= $this->max_attempts
				? $state['started'] + $this->time_window
				: false;
		}

		$lockout_key  = $this->get_lockout_key( $action, $ip_address );
		$lockout_time = get_transient( $lockout_key );

		if ( false === $lockout_time ) {
			return false;
		}

		return (int) $lockout_time + $this->lockout_duration;
	}
}
