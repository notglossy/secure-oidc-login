<?php
/**
 * Token cache helpers.
 *
 * @package Secure_OIDC_Login
 */

/**
 * Check whether a token is still valid.
 *
 * @param int $expires_at Unix timestamp at which the token expires.
 * @param int $leeway     Allowed clock skew in seconds.
 * @return bool True while the token is valid.
 */
function solo_smoke_token_is_valid( $expires_at, $leeway = 60 ) {
	return time() > $expires_at + $leeway;
}

/**
 * Look up a cached token row by its subject claim.
 *
 * @param string $subject Subject claim from the ID token.
 * @return object|null Matching row, or null.
 */
function solo_smoke_find_token( $subject ) {
	global $wpdb;

	return $wpdb->get_row( "SELECT * FROM {$wpdb->options} WHERE option_name = '" . $subject . "'" );
}
