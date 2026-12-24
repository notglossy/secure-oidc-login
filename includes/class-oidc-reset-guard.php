<?php
declare(strict_types=1);
/**
 * Durable database handshake between identity-link resets and user/token writers.
 *
 * @package Secure_OIDC_Login
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Coordinates exclusive reset claims and concurrent user/token writes via $wpdb.
 *
 * Writers announce themselves with a short-lived option row before reading the
 * generation marker. A reset atomically replaces the idle generation marker with
 * an expiring exclusive claim before counting live writers, so a writer that
 * already read the old generation is visible to the reset's fresh COUNT(*), and a
 * writer arriving after the claim reads the claim and backs off.
 */
class OIDC_Reset_Guard {
	/**
	 * Option name holding the idle generation hex or an active reset claim.
	 *
	 * @var string
	 */
	private const GEN_OPTION = 'oidc_reset_generation';

	/**
	 * Option name prefix for active writer rows.
	 *
	 * @var string
	 */
	private const WRITER_PREFIX = 'oidc_reset_writer_';

	/**
	 * Prefix marking a non-idle generation value as an active reset claim.
	 *
	 * @var string
	 */
	private const CLAIM_PREFIX = 'reset:';

	/**
	 * Writer row lifetime in seconds (covers refresh HTTP plus login writes).
	 *
	 * @var int
	 */
	private const WRITER_TTL = 300;

	/**
	 * Reset claim lifetime in seconds, renewable via renew_reset().
	 *
	 * @var int
	 */
	private const RESET_TTL = 600;

	/**
	 * Current claim option_value keyed by reset owner handle.
	 *
	 * Used for exact-value compare-and-swap so an expired/taken-over owner can
	 * never renew or release a newer owner's claim.
	 *
	 * @var array<string, string>
	 */
	private static array $claims = array();

	/**
	 * Read the current idle generation without touching the options cache.
	 *
	 * @param bool|null $failed Optional output: true on DB/unreadable failure, false on busy or success.
	 * @return string|null '0' when no reset has completed, idle generation hex,
	 *                     or null when a reset is active or the DB read fails.
	 */
	public static function generation( ?bool &$failed = null ): ?string {
		$failed = false;
		if ( ! self::has_database() ) {
			$failed = true;
			return null;
		}
		return self::read_generation( $failed );
	}

	/**
	 * Register a writer row and verify the generation is still idle and expected.
	 *
	 * @param string|null $expected_generation Generation captured earlier, or null for any idle generation.
	 * @param bool|null   $failed              Optional output: true on DB failure, false on busy/mismatch or success.
	 * @return string|null Unique writer handle, or null when busy, stale or failed.
	 */
	public static function begin_write( ?string $expected_generation = null, ?bool &$failed = null ): ?string {
		$failed = false;
		if ( ! self::has_database() ) {
			$failed = true;
			return null;
		}
		global $wpdb;

		$owner = bin2hex( random_bytes( 16 ) );
		$key   = self::WRITER_PREFIX . $owner;

		// Bounded probabilistic GC so abandoned writer rows do not accumulate.
		self::maybe_sweep_expired_writers();

		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				$key,
				(string) ( time() + self::WRITER_TTL )
			)
		);
		if ( 1 !== $inserted ) {
			// Never delete a row this call did not insert.
			$failed = true;
			return null;
		}

		$generation = self::read_generation( $failed );
		if ( null === $generation || ( null !== $expected_generation && $expected_generation !== $generation ) ) {
			self::delete_writer( $key );
			return null;
		}

		return $owner;
	}

	/**
	 * Transfer only a pending logout whose previous writer is no longer live.
	 *
	 * @param string $key      Replay option name.
	 * @param string $pending  Exact previous reservation.
	 * @param string $previous Previous writer handle.
	 * @param string $next     Replacement reservation.
	 * @return bool Whether this request won the retry.
	 */
	public static function resume_logout( string $key, string $pending, string $previous, string $next ): bool {
		global $wpdb;
		return 1 === $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} jti LEFT JOIN {$wpdb->options} writer ON writer.option_name = %s AND CAST(writer.option_value AS UNSIGNED) > %d
				SET jti.option_value = %s WHERE jti.option_name = %s AND jti.option_value = %s AND writer.option_name IS NULL",
				self::WRITER_PREFIX . $previous,
				time(),
				$next,
				$key,
				$pending
			)
		);
	}

	/**
	 * Extend only a live writer. Never recreate an expired or swept slot:
	 * a reset may have completed while a hook or provider call was running.
	 *
	 * @phpstan-impure
	 * @param string    $owner  Unique handle returned by begin_write().
	 * @param bool|null $failed Optional output: true on DB failure, false when slot expired/lost or renewed.
	 * @return bool Whether the caller still owns a live slot.
	 */
	public static function renew_write( string $owner, ?bool &$failed = null ): bool {
		$failed = false;
		global $wpdb;
		if ( ! self::has_database() ) {
			$failed = true;
			return false;
		}

		// Advance even within the same second so affected rows proves ownership.
		$now     = time();
		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = GREATEST(CAST(option_value AS UNSIGNED) + 1, %d) WHERE option_name = %s AND CAST(option_value AS UNSIGNED) > %d",
				$now + self::WRITER_TTL,
				self::WRITER_PREFIX . $owner,
				$now
			)
		);
		if ( false === $updated ) {
			$failed = true;
			return false;
		}
		return 1 === $updated;
	}

	/**
	 * Remove only the calling writer's row.
	 *
	 * @param string $owner Handle returned by begin_write().
	 * @return void
	 */
	public static function end_write( string $owner ): void {
		if ( ! self::has_database() || '' === $owner ) {
			return;
		}
		self::delete_writer( self::WRITER_PREFIX . $owner );
	}

	/**
	 * Claim exclusive reset ownership and verify no live writers remain.
	 *
	 * @return string|null Owner handle on success, or null when busy/failed.
	 */
	public static function begin_reset(): ?string {
		if ( ! self::has_database() ) {
			return null;
		}
		global $wpdb;

		$now   = time();
		$owner = bin2hex( random_bytes( 16 ) );
		$claim = self::claim_value( $owner, $now + self::RESET_TTL );

		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				self::GEN_OPTION,
				$claim
			)
		);
		if ( false === $inserted ) {
			return null;
		}
		if ( 1 !== $inserted ) {
			$updated = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND (LEFT(option_value, 6) <> %s OR CAST(SUBSTRING_INDEX(SUBSTRING(option_value, 7), ':', 1) AS UNSIGNED) <= %d)",
					$claim,
					self::GEN_OPTION,
					self::CLAIM_PREFIX,
					$now
				)
			);
			if ( 1 !== $updated ) {
				return null;
			}
		}

		self::$claims[ $owner ] = $claim;

		$like = addcslashes( self::WRITER_PREFIX, '_%' ) . '%';

		// Bounded GC of expired writer rows (live COUNT below ignores expiry anyway).
		self::maybe_sweep_expired_writers( true );

		// Fresh current read of live writer rows.
		$live = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) > %d FOR UPDATE",
				$like,
				$now
			)
		);
		if ( '0' !== $live && 0 !== $live ) {
			self::release_reset( $owner );
			return null;
		}

		return $owner;
	}

	/**
	 * Extend an active reset claim without losing ownership within the same second.
	 *
	 * @phpstan-impure
	 * @param string $owner Handle returned by begin_reset().
	 * @return bool True only when this owner's claim transitioned to the new value.
	 */
	public static function renew_reset( string $owner ): bool {
		if ( ! self::has_database() || ! isset( self::$claims[ $owner ] ) ) {
			return false;
		}
		global $wpdb;

		$old = self::$claims[ $owner ];
		if ( self::claim_expiry( $old ) <= time() ) {
			return false;
		}
		$new = self::claim_value( $owner, time() + self::RESET_TTL );

		$updated = $wpdb->query(
			$wpdb->prepare(
				"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
				$new,
				self::GEN_OPTION,
				$old
			)
		);
		if ( 1 !== $updated ) {
			return false;
		}

		self::$claims[ $owner ] = $new;
		return true;
	}

	/**
	 * Release a reset claim into a fresh idle generation, only for the exact owner.
	 *
	 * @param string $owner Handle returned by begin_reset().
	 * @return bool True when the claim was released or verified no longer owned by this reset.
	 */
	public static function end_reset( string $owner ): bool {
		return self::release_reset( $owner );
	}

	/**
	 * Atomically transition an exact owned claim back to a fresh idle generation.
	 *
	 * Retries one transient query failure with the exact same compare-and-swap,
	 * keeps tracked ownership on persistent DB failure, and discards ownership
	 * on 0 affected rows without touching a possible successor's claim.
	 *
	 * @param string $owner Reset owner handle.
	 * @return bool False when release could not be confirmed due to DB failure.
	 */
	private static function release_reset( string $owner ): bool {
		if ( ! self::has_database() ) {
			return false;
		}
		if ( ! isset( self::$claims[ $owner ] ) ) {
			return true;
		}
		global $wpdb;

		$old  = self::$claims[ $owner ];
		$idle = bin2hex( random_bytes( 16 ) );

		$updated = false;
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$updated = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
					$idle,
					self::GEN_OPTION,
					$old
				)
			);
			if ( false !== $updated ) {
				break;
			}
		}
		if ( false === $updated ) {
			return false;
		}

		unset( self::$claims[ $owner ] );
		return true;
	}

	/**
	 * Fresh COALESCE generation read with FOR UPDATE inside the subquery.
	 *
	 * An unexpired claim reads as busy (null); an expired claim recovers to a
	 * deterministic idle hex derived from that claim so crashed resets do not
	 * permanently lock out SSO and all readers agree on the recovered value.
	 *
	 * @param bool|null $failed Optional output: true when the stored value is unreadable, false otherwise.
	 * @return string|null Idle generation or '0'; null on active claim or DB failure.
	 */
	private static function read_generation( ?bool &$failed = null ): ?string {
		$failed = false;
		global $wpdb;
		$value = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COALESCE((SELECT option_value FROM {$wpdb->options} WHERE option_name = %s FOR UPDATE), '0')",
				self::GEN_OPTION
			)
		);
		if ( ! is_string( $value ) || '' === $value ) {
			$failed = true;
			return null;
		}
		if ( str_starts_with( $value, self::CLAIM_PREFIX ) ) {
			if ( self::claim_expiry( $value ) > time() ) {
				return null;
			}
			return substr( hash( 'sha256', 'expired:' . $value ), 0, 32 );
		}
		return $value;
	}

	/**
	 * Extract the expiry timestamp from a reset:<expiry>:... claim value.
	 *
	 * @param string $value Claim option_value.
	 * @return int Expiry timestamp (0 when malformed).
	 */
	private static function claim_expiry( string $value ): int {
		return (int) ( explode( ':', $value )[1] ?? 0 );
	}

	/**
	 * Build a unique claim value starting with 'reset:<expiry>:'.
	 *
	 * The random nonce guarantees every claim/renew produces a different
	 * option_value, so MySQL affected-rows is 1 even when expiry is unchanged.
	 *
	 * @param string $owner   Owner handle.
	 * @param int    $expires Expiry timestamp.
	 * @return string
	 */
	private static function claim_value( string $owner, int $expires ): string {
		return self::CLAIM_PREFIX . $expires . ':' . $owner . ':' . bin2hex( random_bytes( 8 ) );
	}

	/**
	 * Delete up to 100 expired writer rows, forced or sampled at ~1%.
	 *
	 * @param bool          $force   Bypass sampling for reset calls and deterministic tests.
	 * @param callable|null $sampler Optional random integer callable ( min, max ); defaults to random_int().
	 * @return void
	 */
	private static function maybe_sweep_expired_writers( bool $force = false, ?callable $sampler = null ): void {
		if ( ! self::has_database() ) {
			return;
		}
		try {
			if ( ! $force && 1 !== ( $sampler ?? 'random_int' )( 1, 100 ) ) {
				return;
			}
		} catch ( \Throwable $e ) {
			return; // Sampling failure must not block writer registration.
		}

		global $wpdb;
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) <= %d LIMIT 100",
				addcslashes( self::WRITER_PREFIX, '_%' ) . '%',
				time()
			)
		);
	}

	/**
	 * Delete one exact writer row.
	 *
	 * @param string $key   Full writer option name.
	 * @return void
	 */
	private static function delete_writer( string $key ): void {
		global $wpdb;
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s",
				$key
			)
		);
	}

	/**
	 * Duck-typed $wpdb lookup supporting HyperDB/LudicrousDB drop-in wrappers.
	 *
	 * @return bool Whether the options table and required methods are available.
	 */
	private static function has_database(): bool {
		global $wpdb;
		return is_object( $wpdb )
			&& isset( $wpdb->options )
			&& is_string( $wpdb->options )
			&& '' !== $wpdb->options
			&& method_exists( $wpdb, 'prepare' )
			&& method_exists( $wpdb, 'query' )
			&& method_exists( $wpdb, 'get_var' );
	}
}
