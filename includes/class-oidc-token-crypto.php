<?php
declare(strict_types=1);
/**
 * Token encryption utilities for secure storage.
 *
 * @package Secure_OIDC_Login
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Provides authenticated encryption/decryption for stored tokens.
 *
 * SECURITY: Uses ChaCha20-Poly1305-IETF (Sodium) for authenticated encryption.
 * ChaCha20-Poly1305 is WordPress's preferred cryptographic library and provides:
 * - Confidentiality: 256-bit key makes brute force attacks computationally infeasible
 * - Integrity/Authenticity: Poly1305 authentication tag detects tampering or corruption
 * - Performance: Constant-time operations resistant to timing attacks
 * - Compatibility: Pure-PHP fallback ensures availability on all WordPress installations
 * - Standard: IETF RFC 8439, used in TLS 1.3 and modern security protocols
 *
 * All new tokens are encrypted with Sodium ChaCha20-Poly1305 (v3).
 */
class OIDC_Token_Crypto {
	// Current version (Sodium ChaCha20-Poly1305-IETF)
	const PREFIX_V3       = 'enc:v3:';
	const NONCE_LENGTH_V3 = 12; // SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_NPUBBYTES
	const KEY_LENGTH_V3   = 32; // SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_KEYBYTES

	/**
	 * Check if the environment supports required Sodium functions.
	 *
	 * WordPress includes ParagonIE_Sodium_Compat since 5.2.0, which automatically
	 * provides pure-PHP implementations if the native libsodium extension is not
	 * available. This means Sodium functions are always available in WordPress 5.2+.
	 *
	 * This check exists primarily for edge cases (very old WordPress versions or
	 * corrupted installations) rather than performance concerns - sodium_compat
	 * does not override native functions, it only provides fallbacks.
	 *
	 * @return bool
	 */
	public static function is_supported(): bool {
		// Sodium functions are guaranteed available in WordPress 5.2+
		// Either via native PHP extension or sodium_compat pure-PHP fallback
		return function_exists( 'sodium_crypto_aead_chacha20poly1305_ietf_encrypt' )
			&& function_exists( 'sodium_crypto_aead_chacha20poly1305_ietf_decrypt' );
	}

	/**
	 * Encrypt a token value using Sodium ChaCha20-Poly1305-IETF.
	 *
	 * SECURITY: Uses authenticated encryption (AEAD) which provides:
	 * - Confidentiality: Encrypted ciphertext cannot be read without the key
	 * - Integrity: Authentication tag ensures data hasn't been modified
	 * - Authenticity: Tag proves data was encrypted with the correct key
	 *
	 * @param string $plaintext Token string to encrypt.
	 * @return string|WP_Error Encrypted token with v3 prefix or error.
	 */
	public static function encrypt( string $plaintext ): string|WP_Error {
		if ( '' === $plaintext ) {
			return new WP_Error(
				'oidc_encrypt_empty_input',
				__( 'Cannot encrypt an empty string.', 'secure-oidc-login' )
			);
		}

		if ( ! self::is_supported() ) {
			return new WP_Error(
				'oidc_encryption_unavailable',
				__( 'Sodium cryptography functions are not available on this server.', 'secure-oidc-login' )
			);
		}

		try {
			// Generate random nonce - MUST be unique for each encryption
			// ChaCha20-Poly1305-IETF requires a fresh 12-byte nonce for every operation
			$nonce = random_bytes( self::NONCE_LENGTH_V3 );
			$key   = self::get_key();

			// Encrypt using ChaCha20-Poly1305-IETF AEAD
			// The authentication tag is automatically included in the ciphertext
			// Associated data (AAD) is empty string - could be used for binding context
			$ciphertext = sodium_crypto_aead_chacha20poly1305_ietf_encrypt(
				$plaintext,
				'', // Additional authenticated data (not needed for simple token encryption)
				$nonce,
				$key
			);

			// Concatenate nonce + ciphertext (tag is embedded in ciphertext)
			// Structure: [12 bytes nonce][variable length ciphertext with embedded tag]
			$payload = base64_encode( $nonce . $ciphertext );

			return self::PREFIX_V3 . $payload;

		} catch ( Exception $e ) {
			self::log_error( 'Token encryption failed: ' . $e->getMessage() );
			return new WP_Error( 'oidc_encryption_failed', __( 'Failed to encrypt token.', 'secure-oidc-login' ) );
		}
	}

	/**
	 * Decrypt a stored token if it is encrypted.
	 *
	 * SECURITY: Only v3 (Sodium ChaCha20-Poly1305-IETF) tokens are supported.
	 *
	 * SECURITY: Plaintext and legacy v1/v2 tokens are NO LONGER SUPPORTED.
	 * Users with legacy plaintext tokens must re-authenticate to generate
	 * properly encrypted tokens. This change prevents database leak attacks
	 * from exposing sensitive session tokens.
	 *
	 * @since 0.5.0 Plaintext tokens are rejected - users must re-authenticate.
	 *
	 * @param string $value Stored token value (must be encrypted).
	 * @return string|WP_Error Decrypted token or error on decrypt failure.
	 */
	public static function decrypt_if_needed( string $value ): string|WP_Error {
		if ( '' === $value ) {
			return new WP_Error(
				'oidc_decrypt_empty_input',
				__( 'Cannot decrypt an empty string.', 'secure-oidc-login' )
			);
		}

		// Route to appropriate decryption method based on version prefix
		if ( strpos( $value, self::PREFIX_V3 ) === 0 ) {
			return self::decrypt_v3_sodium( $value );
		}

		// SECURITY: Only v3 tokens are supported. Legacy v1/v2 and plaintext tokens
		// require re-authentication to generate properly encrypted tokens.
		self::log_error( 'Unsupported token format rejected - user must re-authenticate for encrypted token storage.' );
		return new WP_Error(
			'oidc_plaintext_token_rejected',
			__( 'Your session has expired. Please log in again.', 'secure-oidc-login' )
		);
	}

	/**
	 * Decrypt a v3 token encrypted with Sodium ChaCha20-Poly1305-IETF.
	 *
	 * @param string $value Encrypted token with v3 prefix.
	 * @return string|WP_Error Decrypted token or error.
	 */
	private static function decrypt_v3_sodium( string $value ): string|WP_Error {
		if ( ! self::is_supported() ) {
			return new WP_Error(
				'oidc_encryption_unavailable',
				__( 'Sodium cryptography functions are not available on this server.', 'secure-oidc-login' )
			);
		}

		// Remove prefix and decode base64 payload
		$payload = substr( $value, strlen( self::PREFIX_V3 ) );
		$decoded = base64_decode( $payload, true );

		if ( false === $decoded ) {
			return new WP_Error( 'oidc_decryption_failed', __( 'Invalid encrypted token payload.', 'secure-oidc-login' ) );
		}

		// Validate minimum length: nonce (12 bytes) + minimum ciphertext with tag
		// SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_ABYTES = 16 bytes for tag
		$min_length = self::NONCE_LENGTH_V3 + 16;
		if ( strlen( $decoded ) < $min_length ) {
			return new WP_Error( 'oidc_decryption_failed', __( 'Encrypted token payload is too short.', 'secure-oidc-login' ) );
		}

		// Extract components: nonce and ciphertext (which includes embedded tag)
		$nonce      = substr( $decoded, 0, self::NONCE_LENGTH_V3 );
		$ciphertext = substr( $decoded, self::NONCE_LENGTH_V3 );

		try {
			$key       = self::get_key();
			$plaintext = sodium_crypto_aead_chacha20poly1305_ietf_decrypt(
				$ciphertext,
				'', // Additional authenticated data (must match what was used during encryption)
				$nonce,
				$key
			);

			// sodium_crypto_aead_chacha20poly1305_ietf_decrypt returns false on failure
			if ( false === $plaintext ) {
				return new WP_Error( 'oidc_decryption_failed', __( 'Failed to decrypt token.', 'secure-oidc-login' ) );
			}

			return $plaintext;

		} catch ( Exception $e ) {
			self::log_error( 'Token decryption (v3) failed: ' . $e->getMessage() );
			return new WP_Error( 'oidc_decryption_failed', __( 'Failed to decrypt token.', 'secure-oidc-login' ) );
		}
	}

	/**
	 * Log an internal error message (without exposing sensitive data).
	 *
	 * @param string $message Message to log.
	 */
	public static function log_error( string $message ): void {
		error_log( '[Secure OIDC Login] ' . $message );
	}

	/**
	 * Derive a 256-bit encryption key from the WordPress auth salt.
	 *
	 * Uses wp_salt( 'auth' ), which returns AUTH_KEY and AUTH_SALT from
	 * wp-config.php, so a copy of the database alone cannot decrypt the tokens.
	 *
	 * SECURITY: Never pass wp_salt() a custom scheme name here. For anything other
	 * than its four documented schemes, WordPress uses a key stored in the
	 * wp_options table, next to the tokens. v2 tokens were encrypted that way,
	 * which is why they are no longer accepted.
	 *
	 * SECURITY: Changing AUTH_KEY or AUTH_SALT makes all previously encrypted
	 * tokens undecryptable. This is intentional behavior - salt rotation should
	 * invalidate all sessions.
	 *
	 * @return string Binary encryption key (32 bytes / 256 bits).
	 */
	private static function get_key(): string {
		$salt = wp_salt( 'auth' );
		self::warn_if_salt_not_in_config( $salt );

		// The label keeps this key distinct from other uses of the auth salt.
		return hash_hmac( 'sha256', 'secure_oidc_login:token_encryption', $salt, true );
	}

	/**
	 * Log a warning, once per request, if the auth salt is not from wp-config.php.
	 *
	 * WordPress falls back to the database when AUTH_KEY or AUTH_SALT is missing,
	 * duplicated or left at its placeholder value. Sites that override the salt
	 * through the 'salt' filter manage it themselves and are not warned.
	 *
	 * @param string $salt The value returned by wp_salt( 'auth' ).
	 * @return void
	 */
	private static function warn_if_salt_not_in_config( string $salt ): void {
		static $checked = false;

		if ( $checked ) {
			return;
		}
		$checked = true;

		$from_config = defined( 'AUTH_KEY' ) && defined( 'AUTH_SALT' ) && AUTH_KEY . AUTH_SALT === $salt;

		if ( ! $from_config && ! has_filter( 'salt' ) ) {
			self::log_error( 'The token encryption key does not come from AUTH_KEY and AUTH_SALT in wp-config.php and may be stored in the database. Set both to unique values to protect stored tokens.' );
		}
	}
}
