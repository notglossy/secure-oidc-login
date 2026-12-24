<?php
/**
 * Tests for OIDC_User_Index class.
 *
 * @package SecureOIDCLogin\Tests\Unit\User
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\User;

use Brain\Monkey\Functions;
use OIDC_User_Index;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_User;

/**
 * Tests for the OIDC_User_Index indexed lookup helpers.
 *
 * @covers OIDC_User_Index
 */
class OIDCUserIndexTest extends OIDCTestCase
{
    private const ISSUER = 'https://idp.example.com';

    /**
     * Build a WP_User with the given ID.
     *
     * @param int $id The user ID.
     * @return WP_User The user object.
     */
    private function makeUser(int $id): WP_User
    {
        $user = new WP_User($id, 'user' . $id, 'user' . $id . '@example.com');
        return $user;
    }

    /**
     * Test subject_index_key embeds the SHA-256 of the subject in the meta key.
     */
    public function testSubjectIndexKeyEmbedsSubjectHash(): void
    {
        $this->assertSame(
            'oidc_subject_idx_' . hash('sha256', 'user-123-abc'),
            OIDC_User_Index::subject_index_key('user-123-abc')
        );
    }

    /**
     * Test sid_index_key embeds the already-hashed sid in the meta key.
     */
    public function testSidIndexKeyEmbedsSidHash(): void
    {
        $sid_hash = hash('sha256', 'idp-session-1');

        $this->assertSame('oidc_sid_idx_' . $sid_hash, OIDC_User_Index::sid_index_key($sid_hash));
    }

    /**
     * Test find_user_by_subject returns a verified indexed hit without
     * falling back to the legacy meta_value scan.
     */
    public function testFindUserBySubjectReturnsVerifiedIndexedHit(): void
    {
        $user = $this->makeUser(42);
        $queried_keys = [];

        Functions\when('get_users')->alias(function ($args) use ($user, &$queried_keys) {
            $queried_keys[] = $args['meta_key'];
            return OIDC_User_Index::subject_index_key('user-123-abc') === $args['meta_key'] ? [$user] : [];
        });
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) {
            return 'oidc_subject' === $key ? 'user-123-abc' : [];
        });

        $result = OIDC_User_Index::find_user_by_subject('user-123-abc', self::ISSUER);

        $this->assertSame($user, $result);
        $this->assertSame(
            [OIDC_User_Index::subject_index_key('user-123-abc')],
            $queried_keys,
            'A verified indexed hit must not trigger the legacy meta_value scan'
        );
    }

    /**
     * Test find_user_by_subject rejects a stale indexed row whose user is
     * linked to a different subject, deletes it, and uses the legacy scan.
     */
    public function testFindUserBySubjectRejectsStaleIndexedRow(): void
    {
        $stale_user = $this->makeUser(7);
        $real_user = $this->makeUser(42);
        $deleted = [];

        Functions\when('get_users')->alias(function ($args) use ($stale_user, $real_user) {
            if (OIDC_User_Index::subject_index_key('user-123-abc') === $args['meta_key']) {
                return [$stale_user];
            }
            if ('oidc_subject' === $args['meta_key'] && 'user-123-abc' === ($args['meta_value'] ?? null)) {
                return [$real_user];
            }
            return [];
        });
        // The stale user was relinked to a different subject at some point.
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) {
            if ('oidc_issuer' === $key) {
                return self::ISSUER;
            }
            return 42 === $user_id ? 'user-123-abc' : 'someone-else';
        });
        Functions\when('delete_user_meta')->alias(function ($user_id, $key) use (&$deleted) {
            $deleted[] = [$user_id, $key];
            return true;
        });
        Functions\when('update_user_meta')->justReturn(true);

        $result = OIDC_User_Index::find_user_by_subject('user-123-abc', self::ISSUER);

        $this->assertSame($real_user, $result);
        $this->assertContains(
            [7, OIDC_User_Index::subject_index_key('user-123-abc')],
            $deleted,
            'The stale indexed row must be removed'
        );
    }

    /**
     * Test find_user_by_subject falls back to the legacy meta_value scan and
     * lazily indexes the user it finds.
     */
    public function testFindUserBySubjectLazilyIndexesLegacyHit(): void
    {
        $user = $this->makeUser(42);
        $indexed = [];

        Functions\when('get_users')->alias(function ($args) use ($user) {
            if ('oidc_subject' === $args['meta_key'] && 'user-123-abc' === ($args['meta_value'] ?? null)) {
                return [$user];
            }
            return [];
        });
        Functions\when('get_user_meta')->alias(fn($user_id, $key) => 'oidc_issuer' === $key ? self::ISSUER : 'user-123-abc');
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$indexed) {
            $indexed[] = [$user_id, $key, $value];
            return true;
        });

        $result = OIDC_User_Index::find_user_by_subject('user-123-abc', self::ISSUER);

        $this->assertSame($user, $result);
        $this->assertSame(
            [[42, OIDC_User_Index::subject_index_key('user-123-abc'), '1']],
            $indexed
        );
    }

    /**
     * Test find_user_by_subject returns null when neither the index nor the
     * legacy rows match.
     */
    public function testFindUserBySubjectReturnsNullOnMiss(): void
    {
        Functions\when('get_users')->justReturn([]);

        $this->assertNull(OIDC_User_Index::find_user_by_subject('unknown-subject', self::ISSUER));
    }

    /**
     * Test subjects the database considers equal do not resolve to a user.
     *
     * Regression test for #103: WordPress collations ignore case, accents and
     * trailing spaces, so the query can return a user with a similar subject.
     *
     * @dataProvider similarSubjectProvider
     */
    public function testFindUserBySubjectRejectsSimilarSubject(string $subject): void
    {
        $user = $this->makeUser(42);

        Functions\when('get_users')->alias(
            fn($args) => 'oidc_subject' === $args['meta_key'] ? [$user] : []
        );
        Functions\when('get_user_meta')->alias(fn($user_id, $key) => 'oidc_issuer' === $key ? self::ISSUER : 'alice');
        Functions\expect('update_user_meta')->never();

        $this->assertNull(OIDC_User_Index::find_user_by_subject($subject, self::ISSUER));
    }

    /**
     * Subjects MySQL treats as equal to "alice".
     *
     * @return array<string, array{string}>
     */
    public static function similarSubjectProvider(): array
    {
        return [
            'case' => ['ALICE'],
            'accent' => ["alic\u{e9}"],
            'trailing spaces' => ['alice   '],
        ];
    }

    /**
     * Test a similar subject returned first does not hide the exact match.
     */
    public function testFindUserBySubjectLooksPastSimilarSubject(): void
    {
        $similar = $this->makeUser(7);
        $exact = $this->makeUser(42);

        Functions\when('get_users')->alias(function ($args) use ($similar, $exact) {
            if ('oidc_subject' !== $args['meta_key']) {
                return [];
            }
            return array_slice([$similar, $exact], 0, $args['number'] ?? null);
        });
        Functions\when('get_user_meta')->alias(
            fn($user_id, $key) => 'oidc_issuer' === $key ? self::ISSUER : (42 === $user_id ? 'alice' : 'ALICE')
        );
        Functions\when('update_user_meta')->justReturn(true);

        $this->assertSame($exact, OIDC_User_Index::find_user_by_subject('alice', self::ISSUER));
    }

    /**
     * Test link_subject writes the issuer, the legacy row and the indexed row.
     *
     * The issuer must come first: a subject without one matches any issuer.
     */
    public function testLinkSubjectWritesLegacyAndIndexedRows(): void
    {
        $updated = [];

        Functions\when('get_user_meta')->justReturn('');
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$updated) {
            $updated[] = [$user_id, $key, $value];
            return true;
        });

        $result = OIDC_User_Index::link_subject(42, 'user-123-abc', self::ISSUER);

        $this->assertTrue($result);
        $this->assertSame(
            [
                [42, 'oidc_issuer', self::ISSUER],
                [42, 'oidc_subject', 'user-123-abc'],
                [42, OIDC_User_Index::subject_index_key('user-123-abc'), '1'],
            ],
            $updated
        );
    }

    /**
     * Test link_subject drops the previous subject's indexed row when the
     * user is relinked to a different subject.
     */
    public function testLinkSubjectRemovesPreviousSubjectIndex(): void
    {
        $deleted = [];

        Functions\when('get_user_meta')->justReturn('old-subject');
        Functions\when('update_user_meta')->justReturn(true);
        Functions\when('delete_user_meta')->alias(function ($user_id, $key) use (&$deleted) {
            $deleted[] = [$user_id, $key];
            return true;
        });

        $result = OIDC_User_Index::link_subject(42, 'new-subject', self::ISSUER);

        $this->assertTrue($result);
        $this->assertSame(
            [[42, OIDC_User_Index::subject_index_key('old-subject')]],
            $deleted
        );
    }

    /**
     * Test link_subject treats an unchanged-value no-op as success.
     *
     * update_user_meta() returns false when the stored value already equals
     * the new one, not only on write failure. An idempotent re-link (e.g.
     * two concurrent first logins linking the same account) must succeed
     * and still ensure the indexed row exists.
     */
    public function testLinkSubjectTreatsUnchangedSubjectAsSuccess(): void
    {
        $updated = [];
        $deleted = false;

        Functions\when('get_user_meta')->alias(fn($user_id, $key) => 'oidc_issuer' === $key ? self::ISSUER : 'user-123-abc');
        // WP reports an unchanged value as false for every write here.
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$updated) {
            $updated[] = $key;
            return false;
        });
        Functions\when('delete_user_meta')->alias(function () use (&$deleted) {
            $deleted = true;
            return true;
        });

        $result = OIDC_User_Index::link_subject(42, 'user-123-abc', self::ISSUER);

        $this->assertTrue($result);
        $this->assertSame(
            ['oidc_issuer', 'oidc_subject', OIDC_User_Index::subject_index_key('user-123-abc')],
            $updated,
            'The indexed row must still be asserted on an idempotent re-link'
        );
        $this->assertFalse($deleted);
    }

    /**
     * Test link_subject propagates a failed legacy write without touching
     * the index.
     */
    public function testLinkSubjectReturnsFalseWhenLegacyWriteFails(): void
    {
        $updated = [];
        $deleted = false;

        Functions\when('get_user_meta')->justReturn('old-subject');
        Functions\when('update_user_meta')->alias(function ($user_id, $key) use (&$updated) {
            $updated[] = $key;
            return 'oidc_issuer' === $key;
        });
        Functions\when('delete_user_meta')->alias(function () use (&$deleted) {
            $deleted = true;
            return true;
        });

        $result = OIDC_User_Index::link_subject(42, 'new-subject', self::ISSUER);

        $this->assertFalse($result);
        $this->assertSame(['oidc_issuer', 'oidc_subject'], $updated, 'The index row must not be written when the legacy write fails');
        $this->assertFalse($deleted);
    }

    /**
     * Test link_subject reports failure when the issuer cannot be stored.
     */
    public function testLinkSubjectReturnsFalseWhenIssuerWriteFails(): void
    {
        Functions\when('get_user_meta')->justReturn('');
        Functions\when('update_user_meta')->alias(fn($user_id, $key) => 'oidc_issuer' !== $key);

        $this->assertFalse(OIDC_User_Index::link_subject(42, 'user-123-abc', self::ISSUER));
    }

    /**
     * A stall in issuer metadata hooks that outlives the writer must stop
     * link_subject() before the authoritative subject row is written.
     */
    public function testLinkSubjectAbortsBeforeSubjectWriteWhenWriterLostAfterIssuerHooks(): void
    {
        $wpdb = new class {
            public string $options = 'wp_options';
            public bool $issuer_written = false;
            public function prepare($query, ...$args) { return $query; }
            public function get_var($query) { return '0'; }
            public function query($query) { return $this->issuer_written ? 0 : 1; }
        };
        $previous_wpdb = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = $wpdb;

        $written = [];
        try {
            Functions\when('get_user_meta')->justReturn('');
            Functions\when('update_user_meta')->alias(function ($user_id, $key) use (&$written, $wpdb) {
                $written[] = $key;
                if ('oidc_issuer' === $key) {
                    $wpdb->issuer_written = true;
                }
                return true;
            });

            $result = OIDC_User_Index::link_subject(42, 'user-123-abc', self::ISSUER, 'writer-handle');

            $this->assertFalse($result);
            $this->assertSame(['oidc_issuer'], $written, 'Subject and index rows must not be written after a lost writer');
        } finally {
            if (null === $previous_wpdb) {
                unset($GLOBALS['wpdb']);
            } else {
                $GLOBALS['wpdb'] = $previous_wpdb;
            }
        }
    }

    /**
     * link_subject() returns the inserted meta ID (int) on insert and renews a
     * live writer before the subject write.
     */
    public function testLinkSubjectReturnsInsertedMetaIdWithLiveWriter(): void
    {
        $wpdb = new class {
            public string $options = 'wp_options';
            public int $queries = 0;
            public function prepare($query, ...$args) { return $query; }
            public function get_var($query) { return '0'; }
            public function query($query) { ++$this->queries; return 1; }
        };
        $previous_wpdb = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = $wpdb;

        try {
            Functions\when('get_user_meta')->justReturn('');
            Functions\when('update_user_meta')->alias(
                fn($user_id, $key) => 'oidc_subject' === $key ? 4321 : true
            );

            $result = OIDC_User_Index::link_subject(42, 'user-123-abc', self::ISSUER, 'writer-handle');

            $this->assertSame(4321, $result);
            $this->assertSame(1, $wpdb->queries);
        } finally {
            if (null === $previous_wpdb) {
                unset($GLOBALS['wpdb']);
            } else {
                $GLOBALS['wpdb'] = $previous_wpdb;
            }
        }
    }

    /**
     * Test get_linked_user_ids tells a failed query from an empty result.
     */
    public function testGetLinkedUserIds(): void
    {
        $GLOBALS['wpdb'] = new \wpdb();
        $GLOBALS['wpdb']->col = ['3', '7'];
        $this->assertSame([3, 7], OIDC_User_Index::get_linked_user_ids());

        $GLOBALS['wpdb']->col = [];
        $this->assertSame([], OIDC_User_Index::get_linked_user_ids());

        $GLOBALS['wpdb']->last_error = 'server has gone away';
        $this->assertFalse(OIDC_User_Index::get_linked_user_ids());
        unset($GLOBALS['wpdb']);
    }

    /**
     * Build a wpdb stand-in without a usable last_error report.
     *
     * @param array<int, array<int, string>> $cols     Successive get_col() results.
     * @param array<int, mixed>              $vars     Successive get_var() results.
     * @param string|null                    $lastError Value for last_error.
     * @return object The wpdb stand-in.
     */
    private function makeDropInDatabase(array $cols, array $vars, ?string $lastError = null): object
    {
        return new class($cols, $vars, $lastError) {
            public string $usermeta = 'wp_usermeta';
            public $last_error;
            public int $colCalls = 0;
            public int $varCalls = 0;

            public function __construct(private array $cols, private array $vars, ?string $error)
            {
                $this->last_error = $error;
            }

            public function prepare(string $sql, ...$args): string
            {
                return $sql;
            }

            public function get_col(string $sql): array|false
            {
                $result = $this->cols[min($this->colCalls, count($this->cols) - 1)];
                $this->colCalls++;
                return $result;
            }

            public function get_var(string $sql)
            {
                $result = $this->vars[min($this->varCalls, count($this->vars) - 1)];
                $this->varCalls++;
                return $result;
            }
        };
    }

    /**
     * A torn read whose count disagrees once recovers on the single retry.
     */
    public function testGetLinkedUserIdsRetriesOnceOnTransientMismatch(): void
    {
        $previous = $GLOBALS['wpdb'] ?? null;
        $db = $this->makeDropInDatabase([[], ['3', '7']], ['2', '2']);
        $GLOBALS['wpdb'] = $db;

        try {
            $this->assertSame([3, 7], OIDC_User_Index::get_linked_user_ids());
            $this->assertSame(2, $db->colCalls);
            $this->assertSame(2, $db->varCalls);
        } finally {
            $GLOBALS['wpdb'] = $previous;
        }
    }

    /**
     * A mismatch that persists after the retry fails closed without a third try.
     */
    public function testGetLinkedUserIdsFailsClosedOnPersistentMismatch(): void
    {
        $previous = $GLOBALS['wpdb'] ?? null;
        $db = $this->makeDropInDatabase([['3'], ['3']], ['2', '2']);
        $GLOBALS['wpdb'] = $db;

        try {
            $this->assertFalse(OIDC_User_Index::get_linked_user_ids());
            $this->assertSame(2, $db->colCalls);
            $this->assertSame(2, $db->varCalls);
        } finally {
            $GLOBALS['wpdb'] = $previous;
        }
    }

    /**
     * Unreadable counts and explicit SQL errors fail closed without a retry.
     */
    public function testGetLinkedUserIdsDoesNotRetryFailures(): void
    {
        $previous = $GLOBALS['wpdb'] ?? null;

        try {
            foreach ([null, false, 'not-a-count'] as $unreadable) {
                $db = $this->makeDropInDatabase([['3']], [$unreadable]);
                $GLOBALS['wpdb'] = $db;
                $this->assertFalse(OIDC_User_Index::get_linked_user_ids());
                $this->assertSame(1, $db->colCalls);
                $this->assertSame(1, $db->varCalls);
            }

            $GLOBALS['wpdb'] = $this->makeDropInDatabase([false], ['0']);
            $this->assertFalse(OIDC_User_Index::get_linked_user_ids());
            $this->assertSame(1, $GLOBALS['wpdb']->colCalls);
            $this->assertSame(0, $GLOBALS['wpdb']->varCalls);

            $sqlError = $this->makeDropInDatabase([[]], ['1'], 'server has gone away');
            $GLOBALS['wpdb'] = $sqlError;
            $this->assertFalse(OIDC_User_Index::get_linked_user_ids());
            $this->assertSame(1, $sqlError->colCalls);
            $this->assertSame(0, $sqlError->varCalls, 'An explicit SQL error must not trigger a count or retry');
        } finally {
            $GLOBALS['wpdb'] = $previous;
        }
    }

    /**
     * On drop-ins without last_error, bulk cleanup is trusted only when an
     * independent count confirms zero rows remain, whatever delete_metadata returned.
     *
     * @dataProvider bulkCleanupVerificationProvider
     */
    public function testDeleteForAllUsersWithoutLastErrorVerifiesAbsence(bool $deleted, $remaining, bool $expected): void
    {
        $previousDb = $GLOBALS['wpdb'] ?? null;
        $db = $this->makeDropInDatabase([['7']], ['1', $remaining]);
        Functions\expect('wp_cache_delete_multiple')->once()->with([7], 'user_meta')->andReturn([7 => true]);
        $GLOBALS['wpdb'] = $db;
        $argsSeen = [];
        Functions\when('delete_metadata')->alias(function (...$args) use (&$argsSeen, $deleted) {
            $argsSeen[] = $args;
            return $deleted;
        });

        try {
            $this->assertSame($expected, OIDC_User_Index::delete_for_all_users('oidc_refresh_token'));
            $this->assertSame([['user', 0, 'oidc_refresh_token', '', true]], $argsSeen);
            $this->assertSame(2, $db->varCalls);
        } finally {
            $GLOBALS['wpdb'] = $previousDb;
        }
    }

    /**
     * Delete outcomes, remaining counts and expected results.
     *
     * @return array<string, array{bool, mixed, bool}>
     */
    public static function bulkCleanupVerificationProvider(): array
    {
        return [
            'deleted true and absent' => [true, '0', true],
            'deleted false and absent' => [false, 0, true],
            'deleted true but rows remain' => [true, '4', false],
            'deleted false and rows remain' => [false, 1, false],
            'deleted true and count null' => [true, null, false],
            'deleted false and count null' => [false, null, false],
            'deleted true and count non-numeric' => [true, false, false],
        ];
    }

    /**
     * Normal wpdb installs trust last_error without extra count queries.
     */
    public function testDeleteForAllUsersPreservesNormalWpBehavior(): void
    {
        $previousDb = $GLOBALS['wpdb'] ?? null;
        $db = $this->makeDropInDatabase([[]], ['99'], '');
        $GLOBALS['wpdb'] = $db;
        Functions\when('delete_metadata')->justReturn(false);

        try {
            $this->assertTrue(OIDC_User_Index::delete_for_all_users('oidc_refresh_token'));
            $this->assertSame(0, $db->varCalls);

            $db->last_error = 'deadlock';
            Functions\when('delete_metadata')->justReturn(true);
            $this->assertFalse(OIDC_User_Index::delete_for_all_users('oidc_refresh_token'));
        } finally {
            $GLOBALS['wpdb'] = $previousDb;
        }
    }

    /**
     * Test find_user_by_sid_hash returns an indexed hit confirmed by the
     * legacy tracked hashes.
     */
    public function testFindUserBySidHashReturnsVerifiedIndexedHit(): void
    {
        $user = $this->makeUser(7);
        $sid_hash = hash('sha256', 'idp-session-1');
        $queried_keys = [];

        Functions\when('get_users')->alias(function ($args) use ($user, $sid_hash, &$queried_keys) {
            $queried_keys[] = $args['meta_key'];
            return OIDC_User_Index::sid_index_key($sid_hash) === $args['meta_key'] ? [$user] : [];
        });
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) use ($sid_hash) {
            return 'oidc_sid_hash' === $key ? [$sid_hash] : [];
        });

        $result = OIDC_User_Index::find_user_by_sid_hash($sid_hash);

        $this->assertSame($user, $result);
        $this->assertSame([OIDC_User_Index::sid_index_key($sid_hash)], $queried_keys);
    }

    /**
     * Test find_user_by_sid_hash removes a stale indexed row (no matching
     * tracked hash) and falls back to the legacy scan.
     */
    public function testFindUserBySidHashRejectsStaleIndexedRow(): void
    {
        $stale_user = $this->makeUser(7);
        $sid_hash = hash('sha256', 'idp-session-1');
        $deleted = [];

        Functions\when('get_users')->alias(function ($args) use ($stale_user, $sid_hash) {
            return OIDC_User_Index::sid_index_key($sid_hash) === $args['meta_key'] ? [$stale_user] : [];
        });
        // The user no longer tracks this session (cleanup ran on an older build).
        Functions\when('get_user_meta')->justReturn([]);
        Functions\when('delete_user_meta')->alias(function ($user_id, $key) use (&$deleted) {
            $deleted[] = [$user_id, $key];
            return true;
        });

        $result = OIDC_User_Index::find_user_by_sid_hash($sid_hash);

        $this->assertNull($result);
        $this->assertSame([[7, OIDC_User_Index::sid_index_key($sid_hash)]], $deleted);
    }

    /**
     * Test find_user_by_sid_hash falls back to the legacy meta_value scan
     * and lazily indexes the user it finds.
     */
    public function testFindUserBySidHashLazilyIndexesLegacyHit(): void
    {
        $user = $this->makeUser(7);
        $sid_hash = hash('sha256', 'idp-session-1');
        $indexed = [];

        Functions\when('get_users')->alias(function ($args) use ($user, $sid_hash) {
            if ('oidc_sid_hash' === $args['meta_key'] && $sid_hash === ($args['meta_value'] ?? null)) {
                return [$user];
            }
            return [];
        });
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$indexed) {
            $indexed[] = [$user_id, $key, $value];
            return true;
        });

        $result = OIDC_User_Index::find_user_by_sid_hash($sid_hash);

        $this->assertSame($user, $result);
        $this->assertSame([[7, OIDC_User_Index::sid_index_key($sid_hash), '1']], $indexed);
    }

    /**
     * Test find_user_by_sid_hash returns null when nothing matches.
     */
    public function testFindUserBySidHashReturnsNullOnMiss(): void
    {
        Functions\when('get_users')->justReturn([]);

        $this->assertNull(OIDC_User_Index::find_user_by_sid_hash(hash('sha256', 'unknown-session')));
    }

    /**
     * Test index_sid and unindex_sid maintain the indexed row for a session.
     */
    public function testIndexAndUnindexSidMaintainIndexedRow(): void
    {
        $sid_hash = hash('sha256', 'idp-session-1');
        $updated = [];
        $deleted = [];

        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$updated) {
            $updated[] = [$user_id, $key, $value];
            return true;
        });
        Functions\when('delete_user_meta')->alias(function ($user_id, $key) use (&$deleted) {
            $deleted[] = [$user_id, $key];
            return true;
        });

        OIDC_User_Index::index_sid(7, $sid_hash);
        OIDC_User_Index::unindex_sid(7, $sid_hash);

        $this->assertSame([[7, OIDC_User_Index::sid_index_key($sid_hash), '1']], $updated);
        $this->assertSame([[7, OIDC_User_Index::sid_index_key($sid_hash)]], $deleted);
    }

    /**
     * Test unlink_all_users removes the authoritative rows of every user.
     *
     * @dataProvider unlinkAllUsersProvider
     *
     * @param int|null  $linked    Number of linked users, or null if the count fails.
     * @param bool      $deleted   Result of the delete.
     * @param int|null  $remaining Subjects remaining after the delete, or null if unreadable.
     * @param int|false $expected  Expected return value.
     */
    public function testUnlinkAllUsers(?int $linked, bool $deleted, ?int $remaining, int|false $expected): void
    {
        $GLOBALS['wpdb'] = new \wpdb();
        if ($linked > 0) {
            $GLOBALS['wpdb']->col = range(1, $linked);
            Functions\expect('wp_cache_delete_multiple')->once()->with(range(1, $linked), 'user_meta')->andReturn([]);
        }
        $GLOBALS['wpdb']->var = null === $linked ? null : (string) $linked;
        $keys = [];
        Functions\when('delete_metadata')->alias(function ($type, $id, $key, $value, $all) use (&$keys, $deleted, $remaining) {
            $keys[] = $key;
            $GLOBALS['wpdb']->var = null === $remaining ? null : (string) $remaining;
            return $deleted;
        });

        $result = OIDC_User_Index::unlink_all_users();
        unset($GLOBALS['wpdb']);

        $this->assertSame($expected, $result);
        // Issuer rows must stay: deleting them could strip the issuer from a link
        // made during the reset, and that link would then match any issuer.
        $this->assertSame($linked > 0 ? ['oidc_subject'] : [], $keys);
    }

    /**
     * Linked user counts, delete outcomes and expected results.
     *
     * @return array<string, array{int|null, bool, int|null, int|false}>
     */
    public static function unlinkAllUsersProvider(): array
    {
        return [
            'links removed' => [3, true, 0, 3],
            'nothing linked' => [0, false, 0, 0],
            'false-negative drop-in deletes rows despite false return' => [3, false, 0, 3],
            'false-positive drop-in leaves rows despite true return' => [3, true, 3, false],
            'partial deletion leaves rows' => [3, true, 1, false],
            'unreadable post-delete count' => [3, true, null, false],
            'count failed' => [null, true, 0, false],
        ];
    }
}
