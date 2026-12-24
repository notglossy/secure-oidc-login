<?php
declare(strict_types=1);
/**
 * Indexed WordPress user lookups for OIDC identifiers.
 *
 * @package Secure_OIDC_Login
 * @since 1.4.0
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Resolves WordPress users from OIDC identifiers via indexed meta keys.
 *
 * WordPress indexes wp_usermeta.meta_key but not meta_value, so looking a
 * user up by meta value scans every row sharing the key - one row per OIDC
 * user. On large memberships every SSO login (and every back-channel logout)
 * pays that linear scan. These helpers store the identifier's hash *in the
 * meta key* (e.g. oidc_subject_idx_{sha256(sub)}) so the existing meta_key
 * index serves the lookup regardless of user count.
 *
 * The legacy value-bearing rows (meta_key 'oidc_subject' / 'oidc_sid_hash')
 * remain the authoritative store: they are still written on every login and
 * are what other code reads per-user. The indexed rows only accelerate
 * reverse lookups, and every indexed hit is verified against the legacy row
 * so a stale index row can never resolve the wrong user. Rows created before
 * this class existed are found via a value-scan fallback and indexed lazily
 * on first hit, so no migration step is required and downgrades stay safe.
 */
class OIDC_User_Index {

	/**
	 * Meta key prefix for the subject lookup index.
	 *
	 * Full key: prefix + sha256(subject). Hashing keeps arbitrary-length
	 * subjects within the 255-char meta_key column and avoids storing raw
	 * identifiers in the key. A committed index protects adopted login rows.
	 *
	 * @var string
	 */
	const SUBJECT_KEY_PREFIX = 'oidc_subject_idx_';

	/**
	 * Meta key prefix for the IdP session (sid) lookup index.
	 *
	 * Full key: prefix + sha256(sid) - the same hash the legacy
	 * 'oidc_sid_hash' rows store as their value.
	 *
	 * @var string
	 */
	const SID_KEY_PREFIX = 'oidc_sid_idx_';

	/**
	 * Legacy meta key holding the raw OIDC subject as its value.
	 *
	 * @var string
	 */
	const LEGACY_SUBJECT_META_KEY = 'oidc_subject';

	/**
	 * Meta key holding the issuer that the linked subject belongs to.
	 *
	 * A subject is only unique within its issuer (OIDC Core §2). Links made by
	 * versions before this row existed have no issuer until the next login.
	 *
	 * @var string
	 */
	const ISSUER_META_KEY = 'oidc_issuer';

	/**
	 * Build the indexed meta key for an OIDC subject.
	 *
	 * @param string $subject The raw sub claim value.
	 * @return string The indexed meta key.
	 */
	public static function subject_index_key( string $subject ): string {
		return self::SUBJECT_KEY_PREFIX . hash( 'sha256', $subject );
	}

	/**
	 * Build the indexed meta key for a hashed IdP session ID.
	 *
	 * @param string $sid_hash SHA-256 hash of the sid claim value.
	 * @return string The indexed meta key.
	 */
	public static function sid_index_key( string $sid_hash ): string {
		return self::SID_KEY_PREFIX . $sid_hash;
	}

	/**
	 * Find a WordPress user by their OIDC subject identifier.
	 *
	 * Tries the indexed meta key first (served by the meta_key index), then
	 * falls back to the legacy meta_value scan for rows written before the
	 * index existed - lazily indexing the user on a fallback hit.
	 *
	 * @param string $subject The raw sub claim value.
	 * @param string $issuer  The validated iss claim value.
	 * @return WP_User|null User object or null if not found.
	 */
	public static function find_user_by_subject( string $subject, string $issuer ): ?WP_User {
		// Not limited to one row: two issuers can use the same subject for
		// different people, and they share an index key.
		$indexed = get_users( array( 'meta_key' => self::subject_index_key( $subject ) ) );

		foreach ( $indexed as $user ) {
			// SECURITY: Verify against the authoritative legacy row so a stale
			// index row (e.g. left behind by an older build that relinked the
			// account without touching the index) can never resolve the wrong
			// user.
			if ( get_user_meta( $user->ID, self::LEGACY_SUBJECT_META_KEY, true ) !== $subject ) {
				delete_user_meta( $user->ID, self::subject_index_key( $subject ) );
			} elseif ( self::issuer_matches( $user->ID, $issuer ) ) {
				return $user;
			}
		}

		$users = get_users(
			array(
				'meta_key'   => self::LEGACY_SUBJECT_META_KEY,
				'meta_value' => $subject,
			)
		);

		// SECURITY: The database compares meta_value with the column collation,
		// which ignores case, accents and trailing spaces, while sub is
		// case-sensitive (OIDC Core §2). Only an exact match may resolve. The
		// query is not limited to one row, so a near-match cannot hide it.
		foreach ( $users as $user ) {
			if ( get_user_meta( $user->ID, self::LEGACY_SUBJECT_META_KEY, true ) === $subject
				&& self::issuer_matches( $user->ID, $issuer ) ) {
				// Lazy migration: index this user so the next lookup skips the scan.
				update_user_meta( $user->ID, self::subject_index_key( $subject ), '1' );

				return $user;
			}
		}

		return null;
	}

	/**
	 * Check whether a user's link belongs to the given issuer.
	 *
	 * Links without a stored issuer predate the issuer row and match any issuer.
	 *
	 * @param int    $user_id The WordPress user ID.
	 * @param string $issuer  The validated iss claim value.
	 * @return bool True if the link belongs to the issuer or has none stored.
	 */
	private static function issuer_matches( int $user_id, string $issuer ): bool {
		$stored = get_user_meta( $user_id, self::ISSUER_META_KEY, true );

		return empty( $stored ) || $stored === $issuer;
	}

	/**
	 * Check whether an account is already linked to a different identity.
	 *
	 * @param int    $user_id The WordPress user ID.
	 * @param string $subject The raw sub claim value.
	 * @param string $issuer  The validated iss claim value.
	 * @return bool True if the account is linked to another subject or issuer.
	 */
	public static function is_linked_to_other_identity( int $user_id, string $subject, string $issuer ): bool {
		$linked = get_user_meta( $user_id, self::LEGACY_SUBJECT_META_KEY, true );

		// An issuer row without a subject is a leftover, not a link.
		return ! empty( $linked ) && ( $linked !== $subject || ! self::issuer_matches( $user_id, $issuer ) );
	}

	/**
	 * Store the issuer for a link that does not have one yet.
	 *
	 * Best-effort: if the write fails, the next login tries again.
	 *
	 * @param int    $user_id The WordPress user ID.
	 * @param string $issuer  The validated iss claim value.
	 * @return void
	 */
	public static function record_missing_issuer( int $user_id, string $issuer ): void {
		if ( empty( get_user_meta( $user_id, self::ISSUER_META_KEY, true ) ) ) {
			update_user_meta( $user_id, self::ISSUER_META_KEY, $issuer );
		}
	}

	/**
	 * Store the subject-to-user link (legacy row, issuer row and indexed row).
	 *
	 * Returns false only when the authoritative legacy row or the issuer cannot
	 * be written, in which case the index is not touched. A no-op write (the stored value
	 * already equals $subject, which update_user_meta() also reports as
	 * false) counts as success, so idempotent re-links - e.g. two concurrent
	 * first logins linking the same account - cannot fail authentication.
	 * The indexed row itself is best-effort - if it cannot be written, the
	 * value-scan fallback still resolves the user and indexing is
	 * re-attempted on that hit.
	 *
	 * @param int         $user_id The WordPress user ID.
	 * @param string      $subject The raw sub claim value.
	 * @param string      $issuer  The validated iss claim value.
	 * @param string|null $writer  Identity reset writer handle, if held.
	 * @return int|bool Result of the legacy meta write (meta ID, true, or false).
	 */
	public static function link_subject( int $user_id, string $subject, string $issuer, ?string $writer = null ): int|bool {
		$previous = get_user_meta( $user_id, self::LEGACY_SUBJECT_META_KEY, true );

		// SECURITY: The issuer is written first. An issuer without a subject is
		// ignored, but a subject without an issuer would match any issuer.
		if ( false === update_user_meta( $user_id, self::ISSUER_META_KEY, $issuer )
			&& get_user_meta( $user_id, self::ISSUER_META_KEY, true ) !== $issuer ) {
			return false;
		}

		// Issuer metadata writes run hooks that can stall past a reset. Renew
		// immediately before the authoritative subject write and bail on a
		// lost writer, leaving only the inert issuer row behind.
		if ( null !== $writer && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
			return false;
		}

		$result = update_user_meta( $user_id, self::LEGACY_SUBJECT_META_KEY, $subject );

		if ( false === $result ) {
			// update_user_meta() also returns false when the stored value
			// already equals the new one (nothing to write). Re-read to
			// distinguish that idempotent no-op from a genuine write failure.
			if ( get_user_meta( $user_id, self::LEGACY_SUBJECT_META_KEY, true ) !== $subject ) {
				return false;
			}

			$result = true;
		}

		// Relinked to a different subject: drop the old index row so the
		// previous subject can no longer resolve to this user.
		if ( is_string( $previous ) && '' !== $previous && $previous !== $subject ) {
			delete_user_meta( $user_id, self::subject_index_key( $previous ) );
		}

		update_user_meta( $user_id, self::subject_index_key( $subject ), '1' );

		return $result;
	}

	/**
	 * Count the accounts that are linked to an OIDC identity.
	 *
	 * On multisite this covers the whole network, because user meta is shared.
	 *
	 * @return int|false Number of linked accounts, or false if the query failed.
	 */
	public static function count_linked_users(): int|false {
		return self::count_users_with_meta( self::LEGACY_SUBJECT_META_KEY );
	}

	/**
	 * Count distinct users for a metadata key, including during reset cleanup.
	 *
	 * @param string $meta_key User metadata key.
	 * @return int|false User count, or false if the query failed.
	 */
	private static function count_users_with_meta( string $meta_key ): int|false {
		global $wpdb;

		$count = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(DISTINCT user_id) FROM {$wpdb->usermeta} WHERE meta_key = %s",
				$meta_key
			)
		);

		// COUNT() always returns a number. Never coerce a failed query to zero.
		return is_numeric( $count ) ? (int) $count : false;
	}

	/**
	 * Get the IDs of the accounts that are linked to an OIDC identity.
	 *
	 * On drop-ins that cannot report last_error the list length is checked
	 * against an independent count. A numeric count mismatch may come from a
	 * torn read during concurrent logins, so the whole lookup and count are
	 * retried once. SQL errors, unreadable counts and persistent mismatches
	 * fail closed without retrying.
	 *
	 * @return array<int, int>|false User IDs, or false if the query failed.
	 */
	public static function get_linked_user_ids(): array|false {
		return self::user_ids_with_meta( self::LEGACY_SUBJECT_META_KEY );
	}

	/**
	 * Snapshot users whose cached metadata must be invalidated after a bulk delete.
	 *
	 * @param string $meta_key Metadata key.
	 * @return int[]|false User IDs or false on an incomplete read.
	 */
	private static function user_ids_with_meta( string $meta_key ): array|false {
		global $wpdb;

		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$ids = $wpdb->get_col(
				$wpdb->prepare(
					"SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s",
					$meta_key
				)
			);

			// get_col() returns an empty array when the query fails.
			if ( ! is_array( $ids ) ) {
				return false;
			}

			$error = $wpdb->last_error ?? null;
			if ( is_string( $error ) ) {
				return '' === $error ? array_map( 'intval', $ids ) : false;
			}

			$count = self::count_users_with_meta( $meta_key );
			if ( false === $count ) {
				return false;
			}
			if ( $count === count( $ids ) ) {
				return array_map( 'intval', $ids );
			}
		}

		return false;
	}

	/**
	 * Delete a meta key from every user.
	 *
	 * On drop-ins without last_error, both a true and a false return from
	 * delete_metadata() are confirmed by an independent count showing the key
	 * is absent.
	 *
	 * @param string $meta_key The meta key.
	 * @return bool False if the database reported an error or rows may remain. Finding no rows is a success.
	 */
	public static function delete_for_all_users( string $meta_key ): bool {
		global $wpdb;

		$ids = self::user_ids_with_meta( $meta_key );
		if ( false === $ids ) {
			return false;
		}

		// Core skips invalidation on a false-negative DELETE. Save the SQL error
		// before a cache backend can make another query and overwrite it.
		try {
			delete_metadata( 'user', 0, $meta_key, '', true );
			$error = $wpdb->last_error ?? null;
		} finally {
			if ( $ids ) {
				wp_cache_delete_multiple( $ids, 'user_meta' );
			}
		}
		if ( is_string( $error ) && ( '' !== $error || self::LEGACY_SUBJECT_META_KEY !== $meta_key ) ) {
			return '' === $error;
		}

		return 0 === self::count_users_with_meta( $meta_key );
	}

	/**
	 * Remove the identity link from every account.
	 *
	 * Index rows left behind are
	 * harmless: find_user_by_subject() verifies each one against the
	 * authoritative row and removes it on the first miss.
	 *
	 * @return int|false Number of accounts that were linked, or false on failure.
	 */
	public static function unlink_all_users(): int|false {
		$count = self::count_linked_users();

		if ( ! $count ) {
			return $count;
		}

		// delete_metadata() with $delete_all also clears the affected user meta caches.
		// SECURITY: Issuer rows are left in place. Without a subject they are ignored,
		// and the next link overwrites them. Deleting them here could strip the
		// issuer from a link made while this runs, and that link would then match
		// any issuer.
		// A drop-in may return false after deleting the rows, or true while rows
		// remain, so verify the post-delete count rather than the return value.
		return self::delete_for_all_users( self::LEGACY_SUBJECT_META_KEY ) ? $count : false;
	}

	/**
	 * Find a WordPress user by the hash of their IdP session ID.
	 *
	 * Same strategy as find_user_by_subject(): indexed key first, verified
	 * against the authoritative legacy rows, then legacy value-scan fallback
	 * with lazy indexing.
	 *
	 * @param string $sid_hash SHA-256 hash of the sid claim value.
	 * @return WP_User|null User object or null if not found.
	 */
	public static function find_user_by_sid_hash( string $sid_hash ): ?WP_User {
		$indexed = get_users(
			array(
				'meta_key' => self::sid_index_key( $sid_hash ),
				'number'   => 1,
			)
		);

		if ( ! empty( $indexed ) ) {
			$user    = $indexed[0];
			$tracked = get_user_meta( $user->ID, OIDC_Backchannel_Logout::SID_HASH_META_KEY, false );

			if ( is_array( $tracked ) && in_array( $sid_hash, $tracked, true ) ) {
				return $user;
			}

			// Stale index row (e.g. session cleanup ran on a build unaware of
			// the index): remove it and fall through to the legacy scan.
			delete_user_meta( $user->ID, self::sid_index_key( $sid_hash ) );
		}

		$users = get_users(
			array(
				'meta_key'   => OIDC_Backchannel_Logout::SID_HASH_META_KEY,
				'meta_value' => $sid_hash,
				'number'     => 1,
			)
		);

		if ( empty( $users ) ) {
			return null;
		}

		update_user_meta( $users[0]->ID, self::sid_index_key( $sid_hash ), '1' );

		return $users[0];
	}

	/**
	 * Mark the identities a successful login now depends on, including rows
	 * provisionally inserted by another login that has not returned yet.
	 *
	 * @param int                  $user_id WordPress account.
	 * @param array<string, mixed> $claims  Verified ID token claims.
	 */
	public static function commit_login( int $user_id, array $claims ): void {
		if ( isset( $claims['sub'] ) ) {
			update_user_meta( $user_id, self::subject_index_key( (string) $claims['sub'] ), 'committed' );
		}
		if ( ! empty( $claims['sid'] ) && is_string( $claims['sid'] ) ) {
			update_user_meta( $user_id, self::sid_index_key( hash( 'sha256', $claims['sid'] ) ), 'committed' );
		}
	}

	/**
	 * Remove an inserted row only if no completed login adopted that identity.
	 * The index check and deletion must be atomic, even after lease expiry.
	 *
	 * @param int $mid Inserted user metadata ID.
	 */
	public static function rollback_login_row( int $mid ): void {
		global $wpdb;
		$row = get_metadata_by_mid( 'user', $mid );
		if ( ! $row ) {
			return;
		}
		$index = match ( $row->meta_key ) {
			self::LEGACY_SUBJECT_META_KEY => self::subject_index_key( $row->meta_value ),
			OIDC_Backchannel_Logout::SID_HASH_META_KEY => self::sid_index_key( $row->meta_value ),
			default => $row->meta_key, // The inserted SID index itself.
		};
		$wpdb->query(
			$wpdb->prepare(
				"DELETE provisional FROM {$wpdb->usermeta} provisional
				LEFT JOIN {$wpdb->usermeta} adopted ON adopted.user_id = provisional.user_id
				AND adopted.meta_key = %s AND adopted.meta_value = 'committed'
				WHERE provisional.umeta_id = %d AND adopted.umeta_id IS NULL",
				$index,
				$mid
			)
		);
		wp_cache_delete( (int) $row->user_id, 'user_meta' );
	}

	/**
	 * Create (or re-assert) the index row for a tracked IdP session.
	 *
	 * Idempotent: writing an already-present row is a no-op.
	 *
	 * @param int    $user_id  The WordPress user ID.
	 * @param string $sid_hash SHA-256 hash of the sid claim value.
	 * @return int|bool Meta ID when a new index row is inserted, true when an
	 *                  existing row is updated, or false on failure.
	 */
	public static function index_sid( int $user_id, string $sid_hash ): int|bool {
		return update_user_meta( $user_id, self::sid_index_key( $sid_hash ), '1' );
	}

	/**
	 * Remove the index row for an IdP session that is no longer tracked.
	 *
	 * @param int    $user_id  The WordPress user ID.
	 * @param string $sid_hash SHA-256 hash of the sid claim value.
	 * @return void
	 */
	public static function unindex_sid( int $user_id, string $sid_hash ): void {
		delete_user_meta( $user_id, self::sid_index_key( $sid_hash ) );
	}
}
