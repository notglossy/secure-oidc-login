<?php
/**
 * URL helper for validating and building OIDC endpoint URLs.
 *
 * @package Secure_OIDC_Login
 */

declare( strict_types = 1 );

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Validates endpoint URLs and builds query URLs for OIDC endpoints.
 *
 * Some providers (e.g. Azure AD B2C) require a policy parameter on their
 * authorization and end-session endpoints, so the configured endpoint can
 * already carry a query string. Appending with a literal '?' would corrupt
 * the resulting URL.
 *
 * @since 1.4.0
 */
class OIDC_Url {
	/**
	 * Require a valid HTTPS endpoint, allowing HTTP only for explicit testing.
	 *
	 * @param string $url The endpoint URL.
	 * @return bool Whether the URL meets the transport policy.
	 */
	public static function is_allowed_endpoint( string $url ): bool {
		$scheme = self::endpoint_scheme( $url );

		return 'https' === $scheme
			|| ( 'http' === $scheme
				&& true === OIDC_Env::get_bool( 'SECURE_OIDC_ALLOW_INSECURE_DISCOVERY' ) );
	}

	/**
	 * Get the scheme before applying transport policy.
	 *
	 * @param string $url The endpoint URL.
	 * @return string Lowercase scheme, or an empty string for malformed URLs.
	 */
	public static function endpoint_scheme( string $url ): string {
		if ( 0 !== preg_match( '/[\s\x00-\x1f\x7f\\\\]/u', $url ) ) {
			return '';
		}

		// Capture the original UTF-8 host without locale-dependent byte replacement by parse_url().
		$authority = '~^(?<scheme>[a-zA-Z][a-zA-Z0-9+.-]*)://(?:[^/?#@]*@)?(?<host>\[[^\]]+\]|[^:/?#@\[\]]+)(?::(?<port>[0-9]+))?(?:[/?#]|$)~u';
		if ( ! preg_match( $authority, $url, $parts ) ) {
			return '';
		}

		if ( isset( $parts['port'] ) && (int) $parts['port'] > 65535 ) {
			return '';
		}

		$host = $parts['host'];
		if ( str_starts_with( $host, '[' ) ) {
			if ( false === filter_var( substr( $host, 1, -1 ), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
				return '';
			}
		} elseif ( ! preg_match( '/^(?!-)[\p{L}\p{M}\p{N}_-]+(?<!-)(?:\.(?!-)[\p{L}\p{M}\p{N}_-]+(?<!-))*\.?$/u', $host ) ) {
			return '';
		}

		return strtolower( $parts['scheme'] );
	}

	/**
	 * Append query parameters to a URL that may already contain a query string.
	 *
	 * Parameters are encoded with http_build_query(), which urlencodes both keys
	 * and values (unlike add_query_arg()).
	 *
	 * @since 1.4.0
	 *
	 * @param string              $url    The endpoint URL.
	 * @param array<string,mixed> $params Query parameters to append.
	 * @return string The URL with parameters appended.
	 */
	public static function build_query_url( string $url, array $params ): string {
		$query = http_build_query( $params );

		if ( '' === $query ) {
			return $url;
		}

		$separator = str_contains( $url, '?' ) ? '&' : '?';

		return $url . $separator . $query;
	}
}
