<?php
declare(strict_types=1);
/**
 * Decides which logins may proceed when native login is disabled.
 *
 * @package Secure_OIDC_Login
 * @since 1.5.0
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lets application-password logins through and blocks every other password.
 *
 * WordPress resolves normal passwords and application passwords at the same
 * priority of the 'authenticate' filter, and both yield a plain WP_User. The
 * request type (REST / XML-RPC) does not tell them apart either, because
 * XML-RPC accepts both. The only reliable signal is the
 * 'application_password_did_authenticate' action, which core fires solely when
 * an application password was the credential that matched.
 */
class OIDC_Native_Login_Guard {
	/** @var int|null User ID confirmed by an application password, until consumed. */
	private ?int $app_password_user_id = null;

	/**
	 * Remember that an application password authenticated this user.
	 *
	 * Hooked to 'application_password_did_authenticate'.
	 *
	 * @param WP_User $user The authenticated user.
	 * @return void
	 */
	public function record_application_password( WP_User $user ): void {
		$this->app_password_user_id = $user->ID;
	}

	/**
	 * Resolve an authentication attempt while native login is disabled.
	 *
	 * SECURITY: Every rejected attempt gets the same error, replacing any
	 * earlier one. Passing core's "incorrect password" error through would let
	 * an attacker tell a correct password from a wrong one.
	 *
	 * @param WP_User|WP_Error|null $user Result of the earlier authenticate callbacks.
	 * @return WP_User|WP_Error The user if an application password was used, an error otherwise.
	 */
	public function authorize( $user ): WP_User|WP_Error {
		// Consume the confirmation so it cannot vouch for a later attempt in the
		// same request (e.g. XML-RPC system.multicall).
		$confirmed_user_id          = $this->app_password_user_id;
		$this->app_password_user_id = null;

		if ( $user instanceof WP_User && $user->ID === $confirmed_user_id ) {
			return $user;
		}

		return new WP_Error(
			'oidc_native_login_disabled',
			__( '<strong>ERROR</strong>: Username/password authentication is disabled. Please use the Single Sign-On button above.', 'secure-oidc-login' )
		);
	}
}
