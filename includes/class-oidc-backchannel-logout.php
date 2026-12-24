<?php
declare(strict_types=1);
/**
 * Back-channel logout handling per OIDC Back-Channel Logout 1.0.
 *
 * @package Secure_OIDC_Login
 * @since 1.4.0
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Terminates WordPress sessions in response to IdP-initiated logout.
 *
 * The IdP POSTs a signed logout token directly to this site's back-channel
 * endpoint when the user's IdP session ends (logout at the IdP, admin-forced
 * logout, session timeout). Without this, WordPress sessions survive until the
 * auth cookie expires - up to 14 days after the IdP session ended.
 */
class OIDC_Backchannel_Logout {

	/**
	 * User meta key holding SHA-256 hashes of the IdP session IDs (sid claims).
	 *
	 * One meta row per IdP session (non-unique meta), so logout tokens for any
	 * of a user's concurrent IdP sessions can be correlated. Hashed so raw IdP
	 * session identifiers are never stored in the database; lookups compare
	 * hashes, which is all the logout flow needs.
	 *
	 * @var string
	 */
	const SID_HASH_META_KEY = 'oidc_sid_hash';

	/**
	 * Maximum number of IdP session hashes tracked per user.
	 *
	 * Bounds user-meta growth for IdPs that issue a fresh sid on every login.
	 * When exceeded, older associations are dropped; their sessions can still
	 * be logged out via the logout token's sub claim.
	 *
	 * @var int
	 */
	const MAX_TRACKED_SIDS = 10;

	/**
	 * OIDC Client for logout token validation.
	 *
	 * @var OIDC_Client
	 */
	private OIDC_Client $client;

	/**
	 * Token Manager for clearing stored tokens.
	 *
	 * @var OIDC_Token_Manager
	 */
	private OIDC_Token_Manager $token_manager;

	/**
	 * Initialize the back-channel logout handler.
	 *
	 * @param OIDC_Client        $client        The OIDC client for token validation.
	 * @param OIDC_Token_Manager $token_manager The token manager for cleanup.
	 */
	public function __construct( OIDC_Client $client, OIDC_Token_Manager $token_manager ) {
		$this->client        = $client;
		$this->token_manager = $token_manager;
	}

	/**
	 * Record the IdP session ID for a user at login time.
	 *
	 * Called from the OIDC callback when the ID token carries a sid claim, so a
	 * later logout token containing only sid can be mapped back to the user.
	 * Each sid is stored as its own meta row (appended, not overwritten) so
	 * concurrent IdP sessions - e.g. two browsers - all remain correlated.
	 *
	 * @param int                  $user_id  The WordPress user ID.
	 * @param array<string, mixed> $claims   Validated ID token claims.
	 * @param array<int, int>|null $new_mids Optional output list of meta IDs newly
	 *                                       inserted for the SID row and index row.
	 * @return void
	 */
	public static function store_session_id( int $user_id, array $claims, ?array &$new_mids = null ): void {
		$new_mids = array();

		if ( empty( $claims['sid'] ) || ! is_string( $claims['sid'] ) ) {
			return;
		}

		$sid_hash = hash( 'sha256', $claims['sid'] );
		$existing = get_user_meta( $user_id, self::SID_HASH_META_KEY, false );
		$existing = is_array( $existing ) ? $existing : array();

		// Same IdP session re-authenticating: already tracked. Re-assert the
		// indexed row (idempotent) in case this row predates the lookup index.
		if ( in_array( $sid_hash, $existing, true ) ) {
			$index_mid = OIDC_User_Index::index_sid( $user_id, $sid_hash );
			if ( is_int( $index_mid ) ) {
				$new_mids[] = $index_mid;
			}
			return;
		}

		// Bound growth: past the cap, drop all older associations rather than
		// growing forever. Affected sessions remain reachable via the sub claim.
		// Only the legacy rows are counted (the authoritative store), so the
		// indexed rows can never inflate the count toward the cap.
		if ( count( $existing ) >= self::MAX_TRACKED_SIDS ) {
			delete_user_meta( $user_id, self::SID_HASH_META_KEY );

			foreach ( $existing as $stale_hash ) {
				if ( is_string( $stale_hash ) && '' !== $stale_hash ) {
					OIDC_User_Index::unindex_sid( $user_id, $stale_hash );
				}
			}
		}

		$sid_mid = add_user_meta( $user_id, self::SID_HASH_META_KEY, $sid_hash );
		if ( is_int( $sid_mid ) ) {
			$new_mids[] = $sid_mid;
		}

		$index_mid = OIDC_User_Index::index_sid( $user_id, $sid_hash );
		if ( is_int( $index_mid ) ) {
			$new_mids[] = $index_mid;
		}
	}

	/**
	 * Process a back-channel logout request.
	 *
	 * Validates the logout token, resolves the affected user, and destroys all
	 * of their WordPress sessions. Per OIDC Back-Channel Logout 1.0 Section 2.8
	 * the response is 200 on success and 400 for an invalid request.
	 *
	 * @param string $logout_token The raw logout token from the request body.
	 * @return true|WP_Error True if processed, WP_Error (invalid token) otherwise.
	 */
	public function handle_logout_token( string $logout_token ): bool|WP_Error {
		$unavailable       = static fn(): WP_Error => new WP_Error(
			'oidc_reset_unavailable',
			__( 'Back-channel logout is temporarily unavailable. Please try again later.', 'secure-oidc-login' ),
			array( 'status' => 503 )
		);
		$log_guard_failure = static function (): void {
			error_log( '[Secure OIDC Login] Back-channel logout unavailable: reset guard database operation failed.' );
		};

		// Acquire the generation and writer BEFORE validation: validating first
		// would consume the single-use JTI on a database error and prevent the IdP
		// from retrying the same logout token once the database recovers.
		$failed     = false;
		$generation = OIDC_Reset_Guard::generation( $failed );
		if ( $failed ) {
			$log_guard_failure();
			return $unavailable();
		}

		$writer = null;
		if ( null !== $generation ) {
			$writer = OIDC_Reset_Guard::begin_write( $generation, $failed );
			if ( $failed ) {
				$log_guard_failure();
				return $unavailable();
			}
		}

		// Confirmed busy or stale (no writer acquired): still validate so invalid
		// tokens return their WP_Error, then leave cleanup to the active reset.
		if ( null === $writer ) {
			$claims = $this->client->validate_logout_token( $logout_token );
			if ( is_wp_error( $claims ) ) {
				error_log( '[Secure OIDC Login] Back-channel logout token rejected: ' . $claims->get_error_message() );
				return $claims;
			}
			return true;
		}

		try {
			$claims = $this->client->validate_logout_token( $logout_token );
			if ( is_wp_error( $claims ) ) {
				error_log( '[Secure OIDC Login] Back-channel logout token rejected: ' . $claims->get_error_message() );
				return $claims;
			}

			// Validation may have stalled across a reset or writer expiry; confirm
			// this writer slot is still live before touching identity lookups.
			$renew_failed = false;
			if ( ! OIDC_Reset_Guard::renew_write( $writer, $renew_failed ) ) {
				if ( $renew_failed ) {
					$log_guard_failure();
					return $unavailable();
				}
				return true;
			}

			$sub_user = ! empty( $claims['sub'] ) ? OIDC_User_Index::find_user_by_subject( (string) $claims['sub'], (string) ( $claims['iss'] ?? '' ) ) : null;
			$sid_user = ! empty( $claims['sid'] ) ? $this->get_user_by_sid( (string) $claims['sid'] ) : null;

			// SECURITY: If both identifiers are present they must agree; a token whose
			// sub and sid point at different accounts is malformed or mixed up.
			if ( $sub_user && $sid_user && $sub_user->ID !== $sid_user->ID ) {
				error_log( '[Secure OIDC Login] Back-channel logout rejected: sub and sid resolve to different users.' );
				return new WP_Error( 'oidc_error', __( 'Logout token sub and sid identify different users.', 'secure-oidc-login' ) );
			}

			$user = $sub_user ?? $sid_user;

			// No matching user/session: return success without acting. The token was
			// validly signed by the IdP, so this is a session we never had (or already
			// cleaned up) - and a uniform success response avoids confirming which
			// subjects have accounts here (Section 2.8 allows 200 when there is
			// nothing to log out).
			if ( null === $user ) {
				return true;
			}

			$terminate_failed = false;
			$completed        = $this->terminate_user_sessions( $user->ID, $writer, $terminate_failed );
			if ( $terminate_failed ) {
				$log_guard_failure();
				return $unavailable();
			}
			if ( ! $completed ) {
				// Writer ownership was lost (e.g. reset completed): return success
				// without logging a termination that did not complete.
				return true;
			}

			error_log(
				sprintf(
					'[Secure OIDC Login] Back-channel logout: terminated sessions for user %d',
					$user->ID
				)
			);

			return true;
		} finally {
			OIDC_Reset_Guard::end_write( $writer );
		}
	}

	/**
	 * Destroy all WordPress sessions and stored OIDC state for a user.
	 *
	 * The logout token's sid identifies one IdP session, but WordPress sessions
	 * are not mapped one-to-one to IdP sessions, so all WordPress sessions for
	 * the user are destroyed - the conservative reading the spec permits.
	 * delete_user_meta() without a value removes every tracked sid row.
	 *
	 * Renews the reset-guard writer slot before each destructive step so a
	 * stalled logout cannot resume writing after losing its slot to a reset.
	 *
	 * @param int         $user_id The WordPress user ID.
	 * @param string      $writer  Reset-guard writer handle acquired by the caller.
	 * @param bool|null   $failed  Set to true on a renewal database failure, false otherwise.
	 * @return bool True if all cleanup completed, false if writer ownership was lost or a DB failure occurred.
	 */
	private function terminate_user_sessions( int $user_id, string $writer, ?bool &$failed = null ): bool {
		$failed   = false;
		$sessions = WP_Session_Tokens::get_instance( $user_id );

		$renew_failed = false;
		if ( ! OIDC_Reset_Guard::renew_write( $writer, $renew_failed ) ) {
			$failed = $renew_failed;
			return false;
		}
		$sessions->destroy_all();

		$renew_failed = false;
		if ( ! OIDC_Reset_Guard::renew_write( $writer, $renew_failed ) ) {
			$failed = $renew_failed;
			return false;
		}
		$this->token_manager->clear_tokens( $user_id );

		// Capture the tracked hashes before deleting the legacy rows so their
		// indexed counterparts can be removed as well.
		$tracked = get_user_meta( $user_id, self::SID_HASH_META_KEY, false );

		$renew_failed = false;
		if ( ! OIDC_Reset_Guard::renew_write( $writer, $renew_failed ) ) {
			$failed = $renew_failed;
			return false;
		}
		delete_user_meta( $user_id, self::SID_HASH_META_KEY );

		if ( is_array( $tracked ) ) {
			foreach ( $tracked as $sid_hash ) {
				if ( is_string( $sid_hash ) && '' !== $sid_hash ) {
					$renew_failed = false;
					if ( ! OIDC_Reset_Guard::renew_write( $writer, $renew_failed ) ) {
						$failed = $renew_failed;
						return false;
					}
					OIDC_User_Index::unindex_sid( $user_id, $sid_hash );
				}
			}
		}

		return true;
	}

	/**
	 * Find a WordPress user by the hash of their IdP session ID.
	 *
	 * Delegates to OIDC_User_Index so the lookup is served by the wp_usermeta
	 * meta_key index instead of a meta_value scan.
	 *
	 * @param string $sid The sid claim value.
	 * @return WP_User|null User object or null if not found.
	 */
	private function get_user_by_sid( string $sid ): ?WP_User {
		return OIDC_User_Index::find_user_by_sid_hash( hash( 'sha256', $sid ) );
	}
}
