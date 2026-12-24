<?php
declare(strict_types=1);
/**
 * OIDC User Handler class for managing WordPress user creation and mapping.
 *
 * @package Secure_OIDC_Login
 * @since 0.1.0
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles WordPress user creation and mapping from OIDC claims.
 *
 * Maps OIDC identity claims to WordPress user accounts, supporting both
 * automatic user creation and linking to existing accounts.
 */
class OIDC_User_Handler {
	/** @var array<string, mixed> Plugin settings from WordPress options */
	private array $options;

	/**
	 * Initialize the handler with plugin settings.
	 */
	public function __construct() {
		$this->options = get_option( 'secure_oidc_login_settings', array() );
	}

	/**
	 * Get a setting value with environment variable support.
	 *
	 * @param string $key The setting key to retrieve.
	 * @return string The setting value.
	 */
	private function get_setting( $key ): string {
		return Secure_OIDC_Login::get_setting( $key, $this->options );
	}

	/**
	 * Get an existing WordPress user or create a new one based on OIDC claims.
	 *
	 * User lookup strategy and priority (ensures consistent identity mapping):
	 * 1. By OIDC subject identifier (stored in user meta) - most reliable, IdP guarantees uniqueness
	 * 2. By email address (links existing account to OIDC) - convenience for existing users
	 * 3. Create new user (if enabled in settings) - first-time OIDC users
	 *
	 * @param array<string, mixed> $id_token_claims Claims from the ID token.
	 * @param array<string, mixed> $userinfo        Additional claims from userinfo endpoint.
	 * @param string|null          $writer          Identity reset writer handle, if held.
	 * @param int|null             $new_subject_mid Set to the subject meta ID when a new row was inserted.
	 * @return WP_User|WP_Error WordPress user object or error.
	 */
	public function get_or_create_user( array $id_token_claims, array $userinfo = array(), ?string $writer = null, ?int &$new_subject_mid = null ): WP_User|WP_Error {
		$new_subject_mid = null;

		// SECURITY: Validate sub claim consistency per OIDC Core spec §5.3.4.
		// The ID token's sub was cryptographically verified via JWT signature, but the
		// UserInfo response is only authenticated by the bearer access token. If the
		// UserInfo endpoint returns a different sub, or omits it (§5.3.2 makes it
		// REQUIRED), reject authentication to prevent identity spoofing or account
		// takeover. $userinfo is empty when no UserInfo endpoint is configured.
		if ( ! empty( $userinfo ) && isset( $id_token_claims['sub'] )
			&& ( $userinfo['sub'] ?? null ) !== $id_token_claims['sub'] ) {
			$log_msg = sprintf(
				'Sub claim mismatch between ID token and UserInfo (id_token sub: %s, userinfo sub: %s)',
				$id_token_claims['sub'],
				is_scalar( $userinfo['sub'] ?? null ) ? $userinfo['sub'] : '(missing or invalid)'
			);
			error_log( '[Secure OIDC Login] ' . $log_msg );

			return new WP_Error(
				'oidc_sub_mismatch',
				__( 'Authentication failed: subject identifier mismatch between ID token and UserInfo.', 'secure-oidc-login' )
			);
		}

		// Combine claims from both sources (userinfo takes precedence for overlapping keys)
		// This allows userinfo endpoint to provide more detailed/updated information
		$claims = $this->merge_claims( $id_token_claims, $userinfo );

		// The 'sub' (subject) claim is the unique, persistent identifier from the IdP
		// It never changes for a user, even if they change email/username at the IdP
		$subject = isset( $claims['sub'] ) ? $claims['sub'] : null;

		// SECURITY: Taken from the validated ID token, never from UserInfo.
		$issuer = (string) ( $id_token_claims['iss'] ?? '' );

		if ( empty( $subject ) ) {
			return new WP_Error( 'oidc_error', __( 'Missing subject claim in token.', 'secure-oidc-login' ) );
		}

		$email         = $this->get_claim_value( $claims, 'email_claim', 'email' );
		$has_allowlist = '' !== trim( $this->get_setting( 'allowed_email_domains' ) );

		// Verify before revealing whether the domain is allowed, even for linked users.
		if ( $has_allowlist && '' !== $email ) {
			$verification_error = $this->get_email_verification_error( $claims );
			if ( null !== $verification_error ) {
				return $verification_error;
			}
		}

		// A configured allowlist also rejects a missing email because its domain
		// cannot be checked. With no allowlist, linked users may omit email as before.
		if ( $has_allowlist && ! $this->is_email_domain_allowed( $email ) ) {
			// SECURITY: Log domain filtering rejections for security auditing
			$domain  = substr( $email, strpos( $email, '@' ) + 1 );
			$log_msg = sprintf(
				'OIDC authentication blocked: email domain not allowed (email: %s, domain: %s, subject: %s)',
				$email,
				$domain,
				$subject
			);
			error_log( '[Secure OIDC Login] ' . $log_msg );

			return new WP_Error(
				'oidc_domain_not_allowed',
				sprintf(
					/* translators: %s: email domain */
					__( 'Your email domain (%s) is not authorized to access this site. Please contact your administrator.', 'secure-oidc-login' ),
					esc_html( $domain )
				)
			);
		}

		// Step 1: Try to find user by their OIDC subject identifier (stored in oidc_subject user meta)
		// This is the most reliable lookup method as 'sub' is unique and immutable at its issuer
		$user = OIDC_User_Index::find_user_by_subject( $subject, $issuer );

		if ( $user ) {
			OIDC_User_Index::record_missing_issuer( $user->ID, $issuer );

			// Returning user: Update their profile with latest IdP data
			$this->update_user_from_claims( $user, $claims );
			return $user;
		}

		// Without an allowlist, only email-based linking and creation need verification.
		if ( ! $has_allowlist && ! empty( $email ) ) {
			$verification_error = $this->get_email_verification_error( $claims );
			if ( null !== $verification_error ) {
				return $verification_error;
			}
		}

		// Step 2: Try to find and link existing WordPress user by email address
		// This allows existing WordPress users to seamlessly link to OIDC authentication
		if ( ! empty( $email ) ) {
			$user = get_user_by( 'email', $email );

			// SECURITY: The database matches emails with a collation that also ignores
			// accents, so a lookalike address can return someone else's account.
			if ( $user && 0 !== strcasecmp( $user->user_email, $email ) ) {
				error_log( sprintf( '[Secure OIDC Login] Refused to link by email: address is only similar to the one on the account (user_id: %d)', $user->ID ) );

				return new WP_Error(
					'oidc_email_mismatch',
					__( 'Cannot link account: the email address does not exactly match an existing account.', 'secure-oidc-login' )
				);
			}

			if ( $user ) {
				// SECURITY: Email addresses get reassigned, subjects do not. Never move an
				// account that already belongs to one identity to another because the
				// email matches. An administrator can allow it by deleting the user's
				// oidc_subject meta (see README).
				if ( OIDC_User_Index::is_linked_to_other_identity( $user->ID, $subject, $issuer ) ) {
					error_log( sprintf( '[Secure OIDC Login] Refused to link by email: account is already linked to another OIDC identity (user_id: %d)', $user->ID ) );

					return new WP_Error(
						'oidc_account_already_linked',
						__( 'Cannot link account: it is already linked to a different identity.', 'secure-oidc-login' )
					);
				}

				// Renew before linking: prior lookups and checks may have stalled.
				if ( null !== $writer && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
					return new WP_Error(
						'session_expired',
						__( 'Login session expired. Please try again.', 'secure-oidc-login' )
					);
				}

				// Link this WordPress account to the OIDC identity
				// CRITICAL: If metadata storage fails, authentication should fail
				// Without the oidc_subject link, future logins will fail or create duplicate accounts
				$subject_stored = OIDC_User_Index::link_subject( $user->ID, $subject, $issuer, $writer );

				if ( false === $subject_stored ) {
					// link_subject() returns false when its mid-link renewal fails;
					// never report that as a storage failure or leave a link behind.
					if ( null !== $writer && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
						return new WP_Error(
							'session_expired',
							__( 'Login session expired. Please try again.', 'secure-oidc-login' )
						);
					}

					$error_msg = sprintf(
						'Failed to link OIDC identity to existing user (user_id: %d, email: %s, subject: %s)',
						$user->ID,
						$email,
						$subject
					);
					error_log( '[Secure OIDC Login] ' . $error_msg );

					return new WP_Error(
						'oidc_metadata_storage_failed',
						__( 'Failed to link your identity. Please contact the site administrator.', 'secure-oidc-login' )
					);
				}

				if ( is_int( $subject_stored ) ) {
					$new_subject_mid = $subject_stored;
				}

				$this->update_user_from_claims( $user, $claims );
				return $user;
			}
		}

		// No existing user found - check if we should create one
		if ( ! Secure_OIDC_Login::get_bool_setting( 'create_users', $this->options ) ) {
			return new WP_Error( 'oidc_error', __( 'User does not exist and automatic user creation is disabled.', 'secure-oidc-login' ) );
		}

		return $this->create_user( $subject, $issuer, $claims, $writer, $new_subject_mid );
	}

	/**
	 * Merge ID token and UserInfo claims, with UserInfo taking precedence.
	 *
	 * SECURITY: email_verified only says something about the email address it was
	 * issued with. A plain merge could combine the flag from one source with the
	 * address from the other, so it is taken from the source that supplied the
	 * email. The ID token's flag is also accepted when UserInfo repeats the same
	 * address without a flag of its own.
	 *
	 * @param array<string, mixed> $id_token_claims Claims from the ID token.
	 * @param array<string, mixed> $userinfo        Claims from the userinfo endpoint.
	 * @return array<string, mixed> The merged claims.
	 */
	private function merge_claims( array $id_token_claims, array $userinfo ): array {
		$claims         = array_merge( $id_token_claims, $userinfo );
		$id_token_email = $this->get_claim_value( $id_token_claims, 'email_claim', 'email' );
		$userinfo_email = $this->get_claim_value( $userinfo, 'email_claim', 'email' );

		if ( '' === $userinfo_email ) {
			$email_verified = $id_token_claims['email_verified'] ?? null;
		} elseif ( isset( $userinfo['email_verified'] ) || 0 !== strcasecmp( $id_token_email, $userinfo_email ) ) {
			$email_verified = $userinfo['email_verified'] ?? null;
		} else {
			$email_verified = $id_token_claims['email_verified'] ?? null;
		}

		unset( $claims['email_verified'] );
		if ( null !== $email_verified ) {
			$claims['email_verified'] = $email_verified;
		}

		return $claims;
	}

	/**
	 * Create a new WordPress user from OIDC claims.
	 *
	 * @param string $subject The OIDC subject identifier.
	 * @param string $issuer  The validated iss claim value.
	 * @param array<string, mixed> $claims  The merged OIDC claims.
	 * @param string|null          $writer  Identity reset writer handle, if held.
	 * @param int|null             $new_subject_mid Set to the subject meta ID when a new row was inserted.
	 * @return WP_User|WP_Error New user object or error.
	 */
	private function create_user( string $subject, string $issuer, array $claims, ?string $writer = null, ?int &$new_subject_mid = null ): WP_User|WP_Error {
		$username = $this->generate_username( $claims );
		$email    = $this->get_claim_value( $claims, 'email_claim', 'email' );

		if ( empty( $email ) ) {
			return new WP_Error( 'oidc_error', __( 'Email is required to create a user.', 'secure-oidc-login' ) );
		}

		if ( ! is_email( $email ) ) {
			return new WP_Error( 'oidc_error', __( 'Invalid email address.', 'secure-oidc-login' ) );
		}

		$username = $this->ensure_unique_username( $username );

		$user_data = array(
			'user_login'   => $username,
			'user_email'   => $email,
			// SECURITY: Generate a strong random password that the user will never know or use.
			// Users authenticate via OIDC only, not passwords. This prevents:
			// 1. Password-based brute force attacks on OIDC-created accounts
			// 2. Credential stuffing (reusing passwords from other sites)
			// 3. Social engineering attacks to obtain passwords
			// The password is stored in hashed form in the database and provides no value to attackers.
			'user_pass'    => wp_generate_password( 32, true, true ),
			'first_name'   => $this->get_claim_value( $claims, 'first_name_claim', 'given_name' ),
			'last_name'    => $this->get_claim_value( $claims, 'last_name_claim', 'family_name' ),
			'display_name' => $this->generate_display_name( $claims ),
			'role'         => $this->get_default_role(),
		);

		$user_id = wp_insert_user( $user_data );

		if ( is_wp_error( $user_id ) ) {
			return $user_id;
		}

		// wp_insert_user() runs registration hooks that can stall past a reset.
		// Renew before linking the new account; on a lost writer leave the
		// unlinked account in place for the callback/reset path rather than
		// deleting an account a concurrent flow may already be using.
		if ( null !== $writer && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
			return new WP_Error(
				'session_expired',
				__( 'Login session expired. Please try again.', 'secure-oidc-login' )
			);
		}

		// Store OIDC metadata for future authentication
		// CRITICAL: If metadata storage fails, delete the user to prevent orphaned accounts
		$subject_stored = OIDC_User_Index::link_subject( $user_id, $subject, $issuer, $writer );
		if ( is_int( $subject_stored ) ) {
			$new_subject_mid = $subject_stored;
		}

		// link_subject() may have stalled past the lease; check the writer before
		// writing oidc_created (or deleting) even when link_subject() returned false.
		if ( null !== $writer && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
			return $this->session_expired_error();
		}

		$created_stored = update_user_meta( $user_id, 'oidc_created', true );

		// update_user_meta() returns false on failure and on no-op; confirm the value is stored.
		if ( false === $created_stored ) {
			$created_stored = (bool) get_user_meta( $user_id, 'oidc_created', true );
		}

		if ( false === $subject_stored || false === $created_stored ) {
			// A lost writer during oidc_created storage is not a metadata failure:
			// never delete the account (or a replacement created by a reset).
			if ( null !== $writer && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
				return $this->session_expired_error();
			}

			// Rollback: Delete the user we just created since OIDC metadata couldn't be stored
			// Without this metadata, the user cannot authenticate via OIDC on future logins
			require_once ABSPATH . 'wp-admin/includes/user.php';
			wp_delete_user( $user_id );

			$error_msg = sprintf(
				'Failed to store OIDC metadata for user (subject: %s, oidc_subject stored: %s, oidc_created stored: %s)',
				$subject,
				$subject_stored ? 'true' : 'false',
				$created_stored ? 'true' : 'false'
			);
			error_log( '[Secure OIDC Login] ' . $error_msg );

			return new WP_Error(
				'oidc_metadata_storage_failed',
				__( 'Failed to create user account. Please contact the site administrator.', 'secure-oidc-login' )
			);
		}

		/**
		 * Fires after a new user is created via OIDC authentication.
		 *
		 * @param int   $user_id The new user's ID.
		 * @param array $claims  The OIDC claims used to create the user.
		 */
		do_action( 'secure_oidc_login_user_created', $user_id, $claims );

		// Retrieve the created user object
		$user = get_user_by( 'ID', $user_id );

		// Handle edge case: user was deleted between creation and retrieval (race condition or hook interference)
		if ( false === $user ) {
			$error_msg = sprintf(
				'User object not found after creation (user_id: %d, subject: %s). This may indicate a race condition or problematic action hook.',
				$user_id,
				$subject
			);
			error_log( '[Secure OIDC Login] ' . $error_msg );

			return new WP_Error(
				'oidc_user_retrieval_failed',
				__( 'Failed to retrieve user account after creation. Please contact the site administrator.', 'secure-oidc-login' )
			);
		}

		return $user;
	}

	/**
	 * Build the error returned when the identity-reset writer lease is lost.
	 *
	 * @return WP_Error Session expired error.
	 */
	private function session_expired_error(): WP_Error {
		return new WP_Error(
			'session_expired',
			__( 'Login session expired. Please try again.', 'secure-oidc-login' )
		);
	}

	/**
	 * Update an existing user's profile with the latest OIDC claims.
	 *
	 * @param WP_User $user   The user to update.
	 * @param array<string, mixed>   $claims The OIDC claims.
	 */
	private function update_user_from_claims( WP_User $user, array $claims ): void {
		$user_data = array(
			'ID' => $user->ID,
		);

		$first_name = $this->get_claim_value( $claims, 'first_name_claim', 'given_name' );
		$last_name  = $this->get_claim_value( $claims, 'last_name_claim', 'family_name' );

		if ( ! empty( $first_name ) ) {
			$user_data['first_name'] = $first_name;
		}

		if ( ! empty( $last_name ) ) {
			$user_data['last_name'] = $last_name;
		}

		if ( ! empty( $first_name ) || ! empty( $last_name ) ) {
			$user_data['display_name'] = $this->generate_display_name( $claims );
		}

		// Only call wp_update_user if we have fields to update
		if ( count( $user_data ) > 1 ) {
			$update_result = wp_update_user( $user_data );

			// Log failures for debugging, but don't block authentication
			// Profile updates are not critical - the user can still authenticate
			if ( is_wp_error( $update_result ) ) {
				$error_msg = sprintf(
					'Failed to update user profile from OIDC claims (user_id: %d, error: %s)',
					$user->ID,
					$update_result->get_error_message()
				);
				error_log( '[Secure OIDC Login] ' . $error_msg );
			}
		}

		/**
		 * Fires after a user's profile is updated from OIDC claims.
		 *
		 * @param int   $user_id The user's ID.
		 * @param array $claims  The OIDC claims used for the update.
		 */
		do_action( 'secure_oidc_login_user_updated', $user->ID, $claims );
	}

	/**
	 * Generate a WordPress username from OIDC claims.
	 *
	 * Tries multiple claim sources in order of preference:
	 * 1. Configured username claim (e.g., preferred_username)
	 * 2. Email prefix (part before @)
	 * 3. Subject identifier prefix
	 *
	 * @param array<string, mixed> $claims The OIDC claims.
	 * @return string The generated username.
	 */
	private function generate_username( array $claims ): string {
		// Step 1: Try the configured username claim first (most IdP-friendly)
		// This respects the IdP's intended username for the user
		$username = $this->get_claim_value( $claims, 'username_claim', 'preferred_username' );

		// Step 2: Fall back to email prefix if username claim is empty
		// Extract part before @ sign (e.g., "john.doe@example.com" -> "john.doe")
		if ( empty( $username ) ) {
			$email = $this->get_claim_value( $claims, 'email_claim', 'email' );
			if ( ! empty( $email ) ) {
				$username = strstr( $email, '@', true );
			}
		}

		// Step 3: Fall back to subject identifier if email not available
		// Use first 8 characters of sub claim to keep username readable
		// Sub is guaranteed to exist (validated earlier in get_or_create_user)
		if ( empty( $username ) ) {
			$username = isset( $claims['sub'] ) ? 'user_' . substr( $claims['sub'], 0, 8 ) : 'oidc_user';
		}

		// Step 4: Sanitize for WordPress username requirements (alphanumeric, underscore, dash, period, @)
		// The strict=true parameter removes special characters and ensures compatibility
		$username = sanitize_user( $username, true );

		// Step 5: Final fallback if sanitization resulted in empty string
		// This can happen if the username contained only special characters
		if ( empty( $username ) ) {
			$username = 'oidc_user_' . wp_generate_password( 6, false );
		}

		return $username;
	}

	/**
	 * Ensure a username is unique by appending a counter if necessary.
	 *
	 * Handles username collisions when multiple OIDC users would generate the same
	 * WordPress username (e.g., two users with email john@company1.com and john@company2.com
	 * both map to username "john"). Appends _1, _2, etc. until a unique username is found.
	 *
	 * @param string $username The desired username.
	 * @return string A unique username (original or with counter suffix).
	 */
	private function ensure_unique_username( string $username ): string {
		$original_username = $username;
		$counter           = 1;

		// Loop until we find an available username
		// username_exists() checks the wp_users table for existing usernames
		while ( username_exists( $username ) ) {
			$username = $original_username . '_' . $counter;
			++$counter;
		}

		return $username;
	}

	/**
	 * Generate a display name from OIDC claims.
	 *
	 * @param array<string, mixed> $claims The OIDC claims.
	 * @return string The display name.
	 */
	private function generate_display_name( array $claims ): string {
		$first_name = $this->get_claim_value( $claims, 'first_name_claim', 'given_name' );
		$last_name  = $this->get_claim_value( $claims, 'last_name_claim', 'family_name' );

		if ( ! empty( $first_name ) && ! empty( $last_name ) ) {
			return $first_name . ' ' . $last_name;
		}

		if ( ! empty( $first_name ) ) {
			return $first_name;
		}

		if ( ! empty( $last_name ) ) {
			return $last_name;
		}

		// Try the 'name' claim (full name)
		if ( ! empty( $claims['name'] ) ) {
			return $claims['name'];
		}

		// Last resort: use the username
		return $this->get_claim_value( $claims, 'username_claim', 'preferred_username' );
	}

	/**
	 * Get a claim value using the configured claim name from settings.
	 *
	 * @param array<string, mixed>  $claims        The OIDC claims array.
	 * @param string $option_key    The settings key for the claim name.
	 * @param string $default_claim The default claim name if not configured.
	 * @return string The claim value or empty string.
	 */
	private function get_claim_value( array $claims, string $option_key, string $default_claim ): string {
		$claim_name = $this->get_setting( $option_key );
		if ( '' === $claim_name ) {
			$claim_name = $default_claim;
		}
		return isset( $claims[ $claim_name ] ) ? $claims[ $claim_name ] : '';
	}

	/**
	 * Get the default WordPress role for new OIDC users.
	 *
	 * @return string The role slug.
	 */
	private function get_default_role(): string {
		$role = ! empty( $this->options['default_role'] ) ? $this->options['default_role'] : 'subscriber';

		// Ensure the role exists, fall back to subscriber
		if ( ! get_role( $role ) ) {
			$role = 'subscriber';
		}

		return $role;
	}

	/**
	 * Return an error when required email verification is absent.
	 *
	 * @param array<string, mixed> $claims The OIDC claims array.
	 * @return WP_Error|null Verification error, or null when accepted.
	 */
	private function get_email_verification_error( array $claims ): ?WP_Error {
		if ( ! Secure_OIDC_Login::get_bool_setting( 'require_verified_email', $this->options, true )
			|| $this->is_email_verified( $claims ) ) {
			return null;
		}

		return new WP_Error(
			'oidc_error',
			__( 'Cannot link account: email address not verified by identity provider.', 'secure-oidc-login' )
		);
	}

	/**
	 * Check if email is verified, accepting various formats from different IdPs.
	 *
	 * Accepts: boolean true, string "true"/"1", integer 1
	 * Rejects: boolean false, string "false"/"0", integer 0, null, missing claim
	 *
	 * @param array<string, mixed> $claims The OIDC claims array.
	 * @return bool True if email is verified.
	 */
	private function is_email_verified( array $claims ): bool {
		if ( ! isset( $claims['email_verified'] ) ) {
			return false;
		}

		$value = $claims['email_verified'];

		// Handle boolean
		if ( is_bool( $value ) ) {
			return $value === true;
		}

		// Handle integer
		if ( is_int( $value ) ) {
			return $value === 1;
		}

		// Handle string
		if ( is_string( $value ) ) {
			$value = strtolower( trim( $value ) );
			return $value === 'true' || $value === '1';
		}

		// Unknown type - reject for safety
		return false;
	}

	/**
	 * Check if an email address matches allowed domains.
	 *
	 * @param string $email Email address to validate.
	 * @return bool True if allowed, false otherwise.
	 */
	private function is_email_domain_allowed( string $email ): bool {
		$allowed_domains = $this->get_setting( 'allowed_email_domains' );

		// If no domains configured, allow all
		if ( empty( trim( $allowed_domains ) ) ) {
			return true;
		}

		// Extract domain from email
		$email_parts = explode( '@', $email );
		if ( count( $email_parts ) !== 2 ) {
			return false;
		}
		$email_domain = strtolower( trim( $email_parts[1] ) );

		// Parse allowed domains list
		$domain_list = array_map( 'trim', explode( ',', $allowed_domains ) );
		$domain_list = array_map( 'strtolower', $domain_list );

		foreach ( $domain_list as $allowed_domain ) {
			if ( empty( $allowed_domain ) ) {
				continue;
			}

			// Handle wildcard subdomain matching
			if ( strpos( $allowed_domain, '*.' ) === 0 ) {
				$base_domain = substr( $allowed_domain, 2 );
				// Match exact domain or any subdomain
				if ( $email_domain === $base_domain || str_ends_with( $email_domain, '.' . $base_domain ) ) {
					return true;
				}
			} else {
				// Exact domain match
				if ( $email_domain === $allowed_domain ) {
					return true;
				}
			}
		}

		return false;
	}
}
