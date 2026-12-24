<?php
declare(strict_types=1);
/**
 * Automatic token refresh orchestration.
 *
 * @package Secure_OIDC_Login
 * @since 0.7.0
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Orchestrates automatic token refresh before expiration.
 *
 * SECURITY: Implements M3 (automatic token refresh) and M4 (refresh token rotation
 * enforcement) features for improved UX and security.
 *
 * Token Refresh Flow:
 * 1. Check if auto-refresh is enabled
 * 2. Check if token is expiring within buffer period
 * 3. Call IdP token endpoint with refresh token
 * 4. Validate rotation if enforced
 * 5. Store new tokens
 */
class OIDC_Token_Refresh {

	/**
	 * Default refresh buffer in seconds (5 minutes before expiry).
	 *
	 * @var int
	 */
	const DEFAULT_REFRESH_BUFFER = 300;

	/**
	 * Minimum refresh buffer in seconds.
	 *
	 * @var int
	 */
	const MIN_REFRESH_BUFFER = 60;

	/**
	 * Maximum refresh buffer in seconds.
	 *
	 * @var int
	 */
	const MAX_REFRESH_BUFFER = 3600;

	/**
	 * Staleness cutoff window in seconds, subtracted from time() when
	 * comparing a lock row's leading timestamp prefix. Also sets how long a
	 * ':failed' retry cooldown throttles contenders before they may retry.
	 *
	 * @var int
	 */
	const REFRESH_LOCK_TTL = 60;

	/**
	 * Offset added to time() for the lease-expiry prefix on active lock rows.
	 *
	 * Stale takeover compares the stored prefix against time() - REFRESH_LOCK_TTL,
	 * so total lease lifetime from acquisition is offset + REFRESH_LOCK_TTL =
	 * 2 * MAX_HTTP_TIMEOUT + 20 = 80 seconds: long enough to cover two max-length
	 * IdP HTTP round trips (30 s each) plus a margin without letting a crashed
	 * owner's row lock out logins or refreshes permanently.
	 *
	 * @var int
	 */
	private const REFRESH_LEASE_OFFSET = 2 * OIDC_Client::MAX_HTTP_TIMEOUT + 20 - self::REFRESH_LOCK_TTL;

	/**
	 * Option-name prefix for the per-user refresh lock.
	 *
	 * Non-autoloaded rows hold acquisition times, including locks written
	 * by earlier versions. Only the database arbitrates ownership.
	 *
	 * @var string
	 */
	const REFRESH_LOCK_PREFIX = SECURE_OIDC_REFRESH_LOCK_PREFIX;

	/**
	 * OIDC Client instance for token operations.
	 *
	 * @var OIDC_Client
	 */
	private OIDC_Client $client;

	/**
	 * Token Manager instance for storage operations.
	 *
	 * @var OIDC_Token_Manager
	 */
	private OIDC_Token_Manager $token_manager;

	/**
	 * Plugin options cache.
	 *
	 * @var array<string, mixed>|null
	 */
	private ?array $options = null;

	/**
	 * User ID with a token refresh deferred to the shutdown hook, if any.
	 *
	 * A single slot suffices: the init hook defers at most the current user,
	 * and a dropped extra deferral would be retried on that user's next
	 * request within the buffer window anyway.
	 *
	 * @var int|null
	 */
	private ?int $deferred_user_id = null;

	/**
	 * Request-local credential snapshots from failed last-session logouts.
	 *
	 * @var array<int, string>
	 */
	private array $deferred_logout_cleanup = array();

	/**
	 * Initialize the token refresh handler.
	 *
	 * @param OIDC_Client        $client        The OIDC client for token operations.
	 * @param OIDC_Token_Manager $token_manager The token manager for storage.
	 */
	public function __construct( OIDC_Client $client, OIDC_Token_Manager $token_manager ) {
		$this->client        = $client;
		$this->token_manager = $token_manager;
	}

	/**
	 * Check and refresh tokens if needed.
	 *
	 * Main entry point for automatic token refresh. Called from init hook.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return true|WP_Error True if no refresh needed or refresh succeeded, WP_Error on failure.
	 */
	public function maybe_refresh( int $user_id ): bool|WP_Error {
		// Check if auto-refresh is enabled
		if ( ! $this->is_auto_refresh_enabled() ) {
			return true;
		}

		// Check if user has a refresh token
		if ( ! $this->token_manager->has_refresh_token( $user_id ) ) {
			return true;
		}

		// Check if token is expiring within buffer period
		$buffer = $this->get_refresh_buffer();
		if ( ! $this->token_manager->is_token_expired( $user_id, $buffer ) ) {
			return true;
		}

		// Token needs refresh
		return $this->perform_refresh( $user_id, true );
	}

	/**
	 * Acquire the per-user session claim shared by login and logout.
	 *
	 * Atomically takes over an in-flight HTTP refresh (':refresh'), retry
	 * cooldown (':failed'), completed revocation tombstone (':revoked') or
	 * any stale row past the refresh staleness cutoff (abandoned ':reading',
	 * ':session', ':enforcing' or legacy numeric rows), invalidating that
	 * generation. Never replaces a live exclusive ':reading' snapshot,
	 * ':enforcing' commit/revocation or ':session' writer.
	 * Retries only on contention (0 affected rows), never on SQL failure.
	 *
	 * @param int  $user_id The WordPress user ID.
	 * @param bool $wait    Whether to retry contention before giving up.
	 * @return string|false|null Owner token on success, false on database failure, null on contention.
	 */
	public function acquire_session_lock( int $user_id, bool $wait = true ): string|false|null {
		global $wpdb;
		if ( ! is_object( $wpdb ) || empty( $wpdb->options ) || ! method_exists( $wpdb, 'prepare' ) || ! method_exists( $wpdb, 'query' ) ) {
			return false;
		}

		$key      = self::REFRESH_LOCK_PREFIX . $user_id;
		$attempts = $wait ? 6 : 1;
		for ( $attempt = 0; $attempt < $attempts; ++$attempt ) {
			if ( 0 < $attempt ) {
				usleep( 50000 ); // Bounded short wait: at most 250 ms total between retries.
			}

			$value   = ( time() + self::REFRESH_LEASE_OFFSET ) . ':' . bin2hex( random_bytes( 8 ) ) . ':session';
			$claimed = $this->insert_lock_claim( $key, $value );
			if ( false === $claimed ) {
				$this->log_lock_error( 'Session lock insert failed' );
				return false;
			}
			if ( 1 === $claimed ) {
				wp_cache_delete( $user_id, 'user_meta' );
				return $value;
			}

			$taken_over = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND ( option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s OR CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) <= %d )",
					$value,
					$key,
					'%:refresh',
					'%:failed',
					'%:revoked',
					time() - self::REFRESH_LOCK_TTL
				)
			);
			if ( false === $taken_over ) {
				$this->log_lock_error( 'Session lock takeover failed' );
				return false;
			}
			if ( 1 === $taken_over ) {
				wp_cache_delete( $user_id, 'user_meta' );
				return $value;
			}
		}

		return null;
	}

	/**
	 * Release a session claim only if this owner still holds it.
	 *
	 * @param int    $user_id The WordPress user ID.
	 * @param string $owner   Owner token returned by acquire_session_lock().
	 * @return void
	 */
	public function release_session_lock( int $user_id, string $owner ): void {
		global $wpdb;
		if ( ! is_object( $wpdb ) || empty( $wpdb->options ) || ! method_exists( $wpdb, 'prepare' ) || ! method_exists( $wpdb, 'query' ) ) {
			return;
		}
		$this->release_refresh_lock( $user_id, $owner );
		wp_cache_delete( $user_id, 'user_meta' );
	}

	/**
	 * Check tokens and refresh without blocking the response when possible.
	 *
	 * PERFORMANCE: The cheap checks (options, cached meta reads) run inline,
	 * but the IdP round trip (up to a 10s timeout against a degraded IdP) is
	 * deferred to the shutdown hook - after the response has been sent to the
	 * client - whenever the access token is still valid, i.e. merely inside
	 * the refresh buffer. No user request then waits on the IdP. Only a token
	 * that has fully expired is refreshed synchronously: the stored token is
	 * no longer usable for this request, and revocation must take effect
	 * before the request proceeds.
	 *
	 * @since 1.4.0
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return true|WP_Error True when no synchronous refresh was needed (a
	 *                       deferred refresh counts as true) or the synchronous
	 *                       refresh succeeded; WP_Error when it failed.
	 */
	public function maybe_refresh_async( int $user_id ): bool|WP_Error {
		if ( ! $this->is_auto_refresh_enabled() ) {
			return true;
		}

		if ( ! $this->token_manager->has_refresh_token( $user_id ) ) {
			return true;
		}

		if ( ! $this->token_manager->is_token_expired( $user_id, $this->get_refresh_buffer() ) ) {
			return true;
		}

		if ( $this->token_manager->is_token_expired( $user_id, 0 ) ) {
			return $this->perform_refresh( $user_id, true );
		}

		$this->schedule_deferred_refresh( $user_id );

		return true;
	}

	/**
	 * Re-check whether an automatic refresh is still needed under the lock.
	 *
	 * Called after the user_meta cache has been invalidated so token state
	 * reflects any concurrent refresh rather than stale cached metadata.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return bool True when the user still has a refresh token expiring within the buffer.
	 */
	private function still_needs_refresh( int $user_id ): bool {
		if ( ! $this->token_manager->has_refresh_token( $user_id ) ) {
			return false;
		}

		return $this->token_manager->is_token_expired( $user_id, $this->get_refresh_buffer() );
	}

	/**
	 * Queue a user's token refresh to run on the shutdown hook.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return void
	 */
	private function schedule_deferred_refresh( int $user_id ): void {
		if ( null !== $this->deferred_user_id ) {
			return;
		}

		$this->register_deferred_session_work();
		$this->deferred_user_id = $user_id;
	}

	/**
	 * Claim the session for logout, scheduling one retry on a database error.
	 *
	 * @param int  $user_id     The WordPress user ID.
	 * @param bool $allow_retry Whether this logout is responsible for cleanup.
	 * @return string|false|null Session lock result.
	 */
	public function acquire_logout_session_lock( int $user_id, bool $allow_retry ): string|false|null {
		global $wpdb;
		if ( ! $allow_retry || ! is_object( $wpdb ) || ! method_exists( $wpdb, 'suppress_errors' )
			|| ( ! function_exists( 'fastcgi_finish_request' ) && ! function_exists( 'litespeed_finish_request' ) ) ) {
			return $this->acquire_session_lock( $user_id );
		}

		$previous = $wpdb->suppress_errors();
		try {
			$snapshot = $this->token_manager->get_last_session_snapshot( $user_id );
			$owner    = $this->acquire_session_lock( $user_id );
			if ( false === $owner && null !== $snapshot ) {
				$this->defer_logout_cleanup( $user_id, $snapshot );
			}
			return $owner;
		} finally {
			$wpdb->suppress_errors( $previous );
		}
	}

	/**
	 * Retry a verified last-session logout once after a failed database claim.
	 *
	 * @param int    $user_id  The WordPress user ID.
	 * @param string $snapshot Pending credential fingerprint.
	 */
	private function defer_logout_cleanup( int $user_id, string $snapshot ): void {
		$this->register_deferred_session_work();
		$this->deferred_logout_cleanup[ $user_id ] ??= $snapshot;
	}

	/**
	 * Share a single response handoff for deferred cleanup and refresh.
	 */
	private function register_deferred_session_work(): void {
		if ( null === $this->deferred_user_id && ! $this->deferred_logout_cleanup ) {
			// Let other shutdown callbacks finish producing output first.
			add_action( 'shutdown', array( $this, 'run_deferred_session_work' ), PHP_INT_MAX );
		}
	}

	/**
	 * Run deferred logout cleanup before refresh, after handing off the response
	 * when supported. Refresh still runs on servers without a finish function.
	 *
	 * @return void
	 */
	public function run_deferred_session_work(): void {
		if ( null === $this->deferred_user_id && ! $this->deferred_logout_cleanup ) {
			return;
		}

		$user_id                       = $this->deferred_user_id;
		$this->deferred_user_id        = null;
		$cleanup                       = $this->deferred_logout_cleanup;
		$this->deferred_logout_cleanup = array();

		$response_finished = false;
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			$response_finished = fastcgi_finish_request();
		} elseif ( function_exists( 'litespeed_finish_request' ) ) {
			$response_finished = litespeed_finish_request();
		}

		if ( $response_finished ) {
			foreach ( $cleanup as $logout_user_id => $snapshot ) {
				$this->retry_logout_cleanup( $logout_user_id, $snapshot );
			}
		}
		if ( null !== $user_id ) {
			$this->maybe_refresh( $user_id );
		}
	}

	/**
	 * Recheck the last-session snapshot under the claim and retire only those credentials.
	 *
	 * @param int    $user_id  The WordPress user ID.
	 * @param string $snapshot Snapshot taken before the failed claim.
	 */
	private function retry_logout_cleanup( int $user_id, string $snapshot ): void {
		global $wpdb;
		$previous = $wpdb->suppress_errors();
		try {
			$owner = $this->acquire_session_lock( $user_id, false );
			if ( ! is_string( $owner ) ) {
				return;
			}

			try {
				$sessions = WP_Session_Tokens::get_instance( $user_id );
				if ( get_class( $sessions ) === WP_User_Meta_Session_Tokens::class && ! $sessions->get_all() ) {
					$this->token_manager->clear_last_session_tokens( $user_id, self::REFRESH_LOCK_PREFIX . $user_id, $owner, $snapshot );
				}
			} finally {
				$this->release_session_lock( $user_id, $owner );
			}
		} finally {
			$wpdb->suppress_errors( $previous );
		}
	}

	/**
	 * Force a token refresh for a user.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return true|WP_Error True on success, WP_Error on failure.
	 */
	public function refresh( int $user_id ): bool|WP_Error {
		return $this->perform_refresh( $user_id, false );
	}

	/**
	 * Run a token refresh under the per-user lock.
	 *
	 * @param int  $user_id   The WordPress user ID.
	 * @param bool $automatic Whether this is an automatic refresh that must re-check token state.
	 * @return bool|WP_Error True on success, WP_Error on failure.
	 */
	private function perform_refresh( int $user_id, bool $automatic ): bool|WP_Error {
		global $wpdb;
		// CONCURRENCY: Serialize refreshes per user. Parallel requests (multiple tabs,
		// asset requests) would otherwise race: one request replays the old refresh
		// token after another has rotated it, which rotation-enforcing IdPs treat as
		// token reuse and may revoke the whole token family, logging the user out.
		$acquired_at = $this->acquire_refresh_lock( $user_id );
		if ( null === $acquired_at ) {
			// Only an apparently overdue token may need deadline enforcement.
			$expires_at = $this->token_manager->get_expiration_time( $user_id );
			if (
				null === $expires_at
				|| $expires_at > time() - HOUR_IN_SECONDS
				|| ! is_object( $wpdb )
				|| empty( $wpdb->options )
				|| ! method_exists( $wpdb, 'prepare' )
				|| ! method_exists( $wpdb, 'query' )
			) {
				return true;
			}

			// Atomically claim only a failed retry row. Moving off ':failed'
			// keeps other contenders from claiming and revoking twice.
			$claim_value = ( time() + self::REFRESH_LEASE_OFFSET ) . ':' . bin2hex( random_bytes( 8 ) ) . ':enforcing';
			$claimed     = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value LIKE %s",
					$claim_value,
					self::REFRESH_LOCK_PREFIX . $user_id,
					'%:failed'
				)
			);
			if ( false === $claimed ) {
				$this->log_lock_error( 'Overdue refresh lock claim failed' );
				return true;
			}
			if ( 1 !== $claimed ) {
				return true;
			}

			// Reload metadata after claiming: a concurrent refresh may have
			// extended the token. enforce_session_limit() re-checks expiry and
			// returns non-WP_Error when fresh, in which case release our claim.
			wp_cache_delete( $user_id, 'user_meta' );
			$enforced = $this->enforce_session_limit( $user_id, true );
			if ( ! is_wp_error( $enforced ) ) {
				$this->release_refresh_lock( $user_id, $claim_value );
			} elseif ( 'oidc_sessions_revoked' === $enforced->get_error_code() ) {
				// Revocation completed: leave a replaceable tombstone, never
				// a live ':enforcing' row that blocks login for the TTL.
				$this->transition_refresh_lock( $user_id, $claim_value, time() . ':revoked' );
			}
			return $enforced;
		}

		wp_cache_delete( $user_id, 'user_meta' );
		if ( $automatic && ! $this->still_needs_refresh( $user_id ) ) {
			$this->release_refresh_lock( $user_id, $acquired_at );
			return true;
		}

		$phase_owner = $acquired_at;
		$result      = $this->refresh_locked( $user_id, $acquired_at, $phase_owner );
		if ( is_wp_error( $result ) ) {
			// CAS into exclusive commit/enforce phase from our exact current owner
			// before revoking, renewing the lease timestamp after in-flight HTTP.
			// If a session claim replaced us (late invalid_grant or pre-HTTP/
			// pre-store supersession), 0 rows match: never touch the replacement
			// or revoke the new session's sessions.
			$enforcing_value = str_ends_with( $phase_owner, ':enforcing' )
				? $phase_owner
				: ( time() + self::REFRESH_LEASE_OFFSET ) . ':' . bin2hex( random_bytes( 8 ) ) . ':enforcing';
			if ( $phase_owner !== $enforcing_value && ! $this->transition_refresh_lock( $user_id, $phase_owner, $enforcing_value ) ) {
				return $result;
			}

			$enforced = $this->enforce_session_limit( $user_id, $result );
			if ( is_wp_error( $enforced ) && 'oidc_sessions_revoked' === $enforced->get_error_code() ) {
				// Distinct replaceable tombstone: a new login/logout can claim it.
				$this->transition_refresh_lock( $user_id, $enforcing_value, time() . ':revoked' );
			} elseif ( is_wp_error( $enforced ) ) {
				// Retry cooldown uses normal failure timestamp and TTL.
				$this->transition_refresh_lock( $user_id, $enforcing_value, time() . ':failed' );
			}
			return $enforced;
		}

		// refresh_locked already CAS'd into ':enforcing' before store_tokens.
		$this->release_refresh_lock( $user_id, $phase_owner );
		$this->log_refresh_success( $user_id );
		return true;
	}

	/**
	 * Enforce revocation even at shutdown, without relying on wp_logout().
	 *
	 * @param int           $user_id The WordPress user ID.
	 * @param true|WP_Error $result  Failure, or true for a throttled attempt.
	 * @return true|WP_Error Original result unless all sessions were revoked.
	 */
	private function enforce_session_limit( int $user_id, bool|WP_Error $result ): bool|WP_Error {
		if ( ! is_wp_error( $result ) || ! in_array( $result->get_error_code(), array( 'invalid_grant', 'oidc_rotation_required' ), true ) ) {
			$expires_at = $this->token_manager->get_expiration_time( $user_id );
			// Without a known expiry we cannot establish a bounded grace period.
			if ( null !== $expires_at && $expires_at > time() - HOUR_IN_SECONDS ) {
				return $result;
			}
		}

		// Tokens are shared. End every session before removing the credentials
		// that cause subsequent requests to check the user's access.
		do_action( 'secure_oidc_before_session_revocation', $user_id );
		WP_Session_Tokens::get_instance( $user_id )->destroy_all();
		$this->token_manager->clear_tokens( $user_id );

		return new WP_Error(
			'oidc_sessions_revoked',
			__( 'Your session has ended. Please sign in again.', 'secure-oidc-login' )
		);
	}

	/**
	 * Exchange, validate and persist tokens while holding the per-user lock.
	 *
	 * @param int    $user_id      The WordPress user ID.
	 * @param string $reading_owner Exclusive ':reading' owner token.
	 * @param string $phase_owner   In/out current exact lock value for CAS fencing.
	 * @return true|WP_Error True on success, WP_Error on failure.
	 */
	private function refresh_locked( int $user_id, string $reading_owner, string &$phase_owner ): bool|WP_Error {

		// Snapshot the credential while exclusive (':reading', not replaceable by
		// a session claim) so a superseded worker never sends a newer token.
		$refresh_token = $this->token_manager->get_refresh_token( $user_id );
		if ( is_wp_error( $refresh_token ) ) {
			$this->log_refresh_failure( $user_id, 'Unable to retrieve stored refresh token' );
			return $refresh_token;
		}

		// Publish the replaceable in-flight ':refresh' lease only after the
		// snapshot; if a session claim took over meanwhile, abort before HTTP.
		$base          = substr( $reading_owner, 0, (int) strrpos( $reading_owner, ':' ) );
		$refresh_owner = $base . ':refresh';
		if ( ! $this->transition_refresh_lock( $user_id, $reading_owner, $refresh_owner ) ) {
			return new WP_Error(
				'oidc_refresh_superseded',
				__( 'Token refresh superseded by another session.', 'secure-oidc-login' )
			);
		}
		$phase_owner = $refresh_owner;

		// Call the IdP to refresh the token
		$tokens = $this->client->refresh_token( $refresh_token );
		if ( is_wp_error( $tokens ) ) {
			$this->log_refresh_failure( $user_id, 'Token endpoint request failed' );
			return $tokens;
		}

		// Validate access_token is present
		if ( empty( $tokens['access_token'] ) ) {
			$error = new WP_Error(
				'oidc_refresh_invalid_response',
				__( 'Token refresh failed: missing access_token in response.', 'secure-oidc-login' )
			);
			$this->log_refresh_failure( $user_id, 'Missing access_token in refresh response' );
			return $error;
		}

		// Validate id_token if present (OIDC Core Section 12.2)
		if ( ! empty( $tokens['id_token'] ) ) {
			$id_token_validation = $this->validate_refresh_id_token( $user_id, $tokens );
			if ( is_wp_error( $id_token_validation ) ) {
				return $id_token_validation;
			}
		}

		// Check for refresh token rotation
		$rotation_result = $this->handle_rotation( $user_id, $tokens, $refresh_token );
		if ( is_wp_error( $rotation_result ) ) {
			return $rotation_result;
		}

		// Fence late success: CAS exact owner into exclusive commit phase before
		// storage so neither a session claim nor a newer refresh can interleave
		// and have its tokens overwritten by our rotated response. Renew the
		// lease timestamp so post-HTTP storage gets a fresh lease window.
		$enforcing_value = ( time() + self::REFRESH_LEASE_OFFSET ) . ':' . bin2hex( random_bytes( 8 ) ) . ':enforcing';
		if ( ! $this->transition_refresh_lock( $user_id, $phase_owner, $enforcing_value ) ) {
			return new WP_Error(
				'oidc_refresh_superseded',
				__( 'Token refresh superseded by another session.', 'secure-oidc-login' )
			);
		}
		$phase_owner = $enforcing_value;

		// Store the new tokens
		$store_result = $this->token_manager->store_tokens( $user_id, $tokens );
		if ( is_wp_error( $store_result ) ) {
			$this->log_refresh_failure( $user_id, 'Failed to store refreshed tokens' );
			return $store_result;
		}

		return true;
	}

	/**
	 * Atomically acquire the per-user refresh lock.
	 *
	 * add_option() can overwrite a concurrent claim. Use the unique key for
	 * new locks and a conditional update for expired locks, never an
	 * unconditional delete followed by a second claim.
	 *
	 * Active values lead with lease expiry (time() + REFRESH_LEASE_OFFSET) before
	 * the first colon; a row is stale once that prefix passes the cutoff
	 * (time() - REFRESH_LOCK_TTL), giving an 80 s total lease from acquisition.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return string|null Exclusive ':reading' owner token, or null if not acquired.
	 */
	private function acquire_refresh_lock( int $user_id ): ?string {
		global $wpdb;
		if ( ! is_object( $wpdb ) || empty( $wpdb->options ) || ! method_exists( $wpdb, 'prepare' ) || ! method_exists( $wpdb, 'query' ) ) {
			return null;
		}

		$key     = self::REFRESH_LOCK_PREFIX . $user_id;
		$now     = time();
		$value   = ( $now + self::REFRESH_LEASE_OFFSET ) . ':' . bin2hex( random_bytes( 8 ) ) . ':reading';
		$claimed = $this->insert_lock_claim( $key, $value );
		if ( false === $claimed ) {
			$this->log_lock_error( 'Refresh lock insert failed' );
			return null;
		}
		if ( 0 === $claimed ) {
			$claimed = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) <= %d",
					$value,
					$key,
					$now - self::REFRESH_LOCK_TTL
				)
			);
			if ( false === $claimed ) {
				$this->log_lock_error( 'Refresh lock stale takeover failed' );
				return null;
			}
		}
		if ( 1 !== $claimed ) {
			return null;
		}

		$this->maybe_sweep_expired_locks();
		return $value;
	}

	/**
	 * Insert a new lock row atomically via the option_name unique key.
	 *
	 * @param string $key   Option name.
	 * @param string $value Initial lock value.
	 * @return int|false Affected rows (1 claimed, 0 duplicate) or false on SQL error.
	 */
	private function insert_lock_claim( string $key, string $value ): int|false {
		global $wpdb;
		return $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				$key,
				$value
			)
		);
	}

	/**
	 * Log a generic lock database failure without exposing database details.
	 *
	 * @param string $message Short failure description (always mentions lock).
	 * @return void
	 */
	private function log_lock_error( string $message ): void {
		error_log( '[Secure OIDC Login] ' . $message );
	}

	/**
	 * Atomically transition the lock from an exact expected value.
	 *
	 * Logs only a generic message on database failure (false); a clean 0
	 * affected rows is ordinary contention/supersession and stays silent.
	 *
	 * @param int    $user_id  The WordPress user ID.
	 * @param string $expected Exact current option_value owned by caller.
	 * @param string $value    New option_value to write.
	 * @return bool True only when exactly one row transitioned.
	 */
	private function transition_refresh_lock( int $user_id, string $expected, string $value ): bool {
		global $wpdb;
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
				$value,
				self::REFRESH_LOCK_PREFIX . $user_id,
				$expected
			)
		);
		if ( false === $updated ) {
			error_log( '[Secure OIDC Login] Refresh lock state transition failed' );
			return false;
		}
		return 1 === $updated;
	}

	/**
	 * Release only this request's claim, not a later owner's replacement.
	 *
	 * @param int        $user_id     The WordPress user ID.
	 * @param int|string $acquired_at Claim value (timestamp or timestamped enforcement claim).
	 */
	private function release_refresh_lock( int $user_id, int|string $acquired_at ): void {
		global $wpdb;
		$deleted = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
				self::REFRESH_LOCK_PREFIX . $user_id,
				(string) $acquired_at
			)
		);
		if ( false === $deleted ) {
			error_log( '[Secure OIDC Login] Refresh lock release failed' );
		}
	}

	/**
	 * Remove abandoned locks even for users who never return.
	 *
	 * @param bool          $force   Bypass sampling for deterministic tests.
	 * @param callable|null $sampler Optional random integer callable ( min, max ); defaults to random_int().
	 */
	private function maybe_sweep_expired_locks( bool $force = false, ?callable $sampler = null ): void {
		global $wpdb;
		if ( ! is_object( $wpdb ) || empty( $wpdb->options ) || ! method_exists( $wpdb, 'query' ) || ! method_exists( $wpdb, 'prepare' ) || ! method_exists( $wpdb, 'esc_like' ) ) {
			return;
		}
		try {
			if ( ! $force && 1 !== ( $sampler ?? 'random_int' )( 1, 100 ) ) {
				return;
			}
		} catch ( \Throwable $e ) {
			return; // Sampling failure must not prevent a refresh.
		}

		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) <= %d LIMIT 100",
				$wpdb->esc_like( self::REFRESH_LOCK_PREFIX ) . '%',
				time() - self::REFRESH_LOCK_TTL
			)
		);
	}

	/**
	 * Check if automatic token refresh is enabled.
	 *
	 * @return bool True if auto-refresh is enabled.
	 */
	public function is_auto_refresh_enabled(): bool {
		return Secure_OIDC_Login::get_bool_setting( 'enable_auto_token_refresh', $this->get_options() );
	}

	/**
	 * Get the refresh buffer in seconds.
	 *
	 * @return int Seconds before expiry to trigger refresh.
	 */
	public function get_refresh_buffer(): int {
		$options = $this->get_options();

		if ( empty( $options['token_refresh_buffer'] ) ) {
			return self::DEFAULT_REFRESH_BUFFER;
		}

		$buffer = (int) $options['token_refresh_buffer'];

		// Clamp to valid range
		if ( $buffer < self::MIN_REFRESH_BUFFER ) {
			return self::MIN_REFRESH_BUFFER;
		}

		if ( $buffer > self::MAX_REFRESH_BUFFER ) {
			return self::MAX_REFRESH_BUFFER;
		}

		return $buffer;
	}

	/**
	 * Check if refresh token rotation enforcement is enabled.
	 *
	 * @return bool True if rotation is enforced.
	 */
	public function is_rotation_enforced(): bool {
		return Secure_OIDC_Login::get_bool_setting( 'enforce_refresh_token_rotation', $this->get_options() );
	}

	/**
	 * Handle refresh token rotation detection and enforcement.
	 *
	 * @param int                  $user_id           The WordPress user ID.
	 * @param array<string, mixed> $tokens            New tokens from IdP.
	 * @param string               $old_refresh_token The previous refresh token.
	 * @return true|WP_Error True if rotation handling passed, WP_Error if enforced and failed.
	 */
	private function handle_rotation( int $user_id, array $tokens, string $old_refresh_token ): bool|WP_Error {
		// Check if a new refresh token was provided
		$new_refresh_token = $tokens['refresh_token'] ?? '';

		if ( empty( $new_refresh_token ) ) {
			// No new refresh token received - IdP didn't rotate
			$this->log_rotation_warning( $user_id );

			if ( $this->is_rotation_enforced() ) {
				$this->log_rotation_enforced_failure( $user_id );
				return new WP_Error(
					'oidc_rotation_required',
					__( 'Token refresh failed: refresh token rotation required but not received from IdP.', 'secure-oidc-login' )
				);
			}

			return true;
		}

		// Check if the token was actually rotated (new != old)
		if ( ! $this->token_manager->was_refresh_token_rotated( $user_id, $new_refresh_token ) ) {
			// Same token returned - effectively no rotation
			$this->log_rotation_warning( $user_id );

			if ( $this->is_rotation_enforced() ) {
				$this->log_rotation_enforced_failure( $user_id );
				return new WP_Error(
					'oidc_rotation_required',
					__( 'Token refresh failed: refresh token rotation required but IdP returned same token.', 'secure-oidc-login' )
				);
			}
		}

		return true;
	}

	/**
	 * Validate id_token received during token refresh.
	 *
	 * Per OIDC Core Section 12.2, refreshed id_tokens must have their iss, sub,
	 * and aud validated. The sub claim must match the originally authenticated subject.
	 *
	 * @param int                  $user_id The WordPress user ID.
	 * @param array<string, mixed> $tokens  New tokens from IdP including id_token.
	 * @return true|WP_Error True if validation passed, WP_Error on failure.
	 */
	private function validate_refresh_id_token( int $user_id, array $tokens ): bool|WP_Error {
		// Validate JWT signature, issuer, audience, expiration, and at_hash
		$claims = $this->client->validate_id_token( $tokens['id_token'], null, null, $tokens['access_token'] ?? null );
		if ( is_wp_error( $claims ) ) {
			$this->log_refresh_failure( $user_id, 'Refreshed id_token validation failed' );
			return new WP_Error(
				'oidc_refresh_id_token_invalid',
				__( 'Token refresh failed: refreshed id_token failed validation.', 'secure-oidc-login' )
			);
		}

		// Verify sub claim matches stored subject (OIDC Core Section 12.2)
		$stored_subject = get_user_meta( $user_id, 'oidc_subject', true );
		if ( empty( $stored_subject ) ) {
			$this->log_refresh_failure( $user_id, 'No stored OIDC subject found for sub claim verification' );
			return new WP_Error(
				'oidc_refresh_subject_missing',
				__( 'Token refresh failed: no stored subject for verification.', 'secure-oidc-login' )
			);
		}

		if ( ! isset( $claims['sub'] ) || $claims['sub'] !== $stored_subject ) {
			$this->log_refresh_failure( $user_id, 'Refreshed id_token sub claim does not match stored subject' );
			return new WP_Error(
				'oidc_refresh_subject_mismatch',
				__( 'Token refresh failed: subject mismatch in refreshed id_token.', 'secure-oidc-login' )
			);
		}

		return true;
	}

	/**
	 * Get plugin options with caching.
	 *
	 * @return array<string, mixed> Plugin options.
	 */
	private function get_options(): array {
		if ( null === $this->options ) {
			$this->options = get_option( 'secure_oidc_login_settings', array() );
		}
		return $this->options;
	}

	/**
	 * Log successful token refresh.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return void
	 */
	private function log_refresh_success( int $user_id ): void {
		error_log(
			sprintf(
				'[Secure OIDC Login] Access token refreshed for user %d',
				$user_id
			)
		);
	}

	/**
	 * Log token refresh failure.
	 *
	 * @param int    $user_id The WordPress user ID.
	 * @param string $error   Fixed, controlled failure reason (never remote or token-derived text).
	 * @return void
	 */
	private function log_refresh_failure( int $user_id, string $error ): void {
		error_log(
			sprintf(
				'[Secure OIDC Login] Token refresh failed for user %d: %s',
				$user_id,
				$error
			)
		);
	}

	/**
	 * Log warning when rotation not received (but not enforced).
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return void
	 */
	private function log_rotation_warning( int $user_id ): void {
		error_log(
			sprintf(
				'[Secure OIDC Login] SECURITY: Refresh token rotation not received from IdP for user %d',
				$user_id
			)
		);
	}

	/**
	 * Log failure when rotation is enforced but not received.
	 *
	 * @param int $user_id The WordPress user ID.
	 * @return void
	 */
	private function log_rotation_enforced_failure( int $user_id ): void {
		error_log(
			sprintf(
				'[Secure OIDC Login] SECURITY: Token refresh failed - rotation required but not received for user %d',
				$user_id
			)
		);
	}
}
