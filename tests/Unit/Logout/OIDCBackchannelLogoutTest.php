<?php
/**
 * Tests for OIDC_Backchannel_Logout class.
 *
 * @package SecureOIDCLogin\Tests\Unit\Logout
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Logout;

use Brain\Monkey\Functions;
use Mockery;
use OIDC_Backchannel_Logout;
use OIDC_Client;
use OIDC_Reset_Guard;
use OIDC_Token_Manager;
use OIDC_User_Index;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;
use WP_Session_Tokens;
use WP_User;

/**
 * Minimal stateful $wpdb stand-in for exercising the real reset guard.
 */
class LogoutResetFakeWpdb
{
    public string $options = 'wp_options';

    /** @var array<string, string> */
    public array $rows = [];

    /** @var array<int, mixed> */
    private array $last_args = [];

    public int $renew_calls = 0;
    public ?int $fail_renew_at = null;
    public ?int $fail_renew_query_at = null;
    public bool $fail_inserts = false;
    public bool $zero_insert = false;
    public bool $fail_generation_reads = false;

    /** @var callable|null Invoked once after a writer row is inserted. */
    public $after_writer_insert = null;

    public function prepare(string $query, ...$args): string
    {
        $this->last_args = $args;
        return $query;
    }

    public function query(string $sql)
    {
        $args = $this->last_args;
        $this->last_args = [];

        if (str_starts_with($sql, 'INSERT IGNORE')) {
            if ($this->fail_inserts) {
                return false;
            }
            if ($this->zero_insert) {
                return 0;
            }
            $name = (string) $args[0];
            if (isset($this->rows[$name])) {
                return 0;
            }
            $this->rows[$name] = (string) $args[1];
            if (str_starts_with($name, 'oidc_reset_writer_') && is_callable($this->after_writer_insert)) {
                $hook = $this->after_writer_insert;
                $this->after_writer_insert = null;
                $hook($this);
            }
            return 1;
        }

        if (str_starts_with($sql, 'DELETE')) {
            if (str_contains($sql, 'LIMIT')) {
                $removed = 0;
                $now = (int) $args[1];
                foreach ($this->rows as $name => $value) {
                    if ($removed >= 100) {
                        break;
                    }
                    // Sweep only expired writer rows, never live writers or claims.
                    if (str_starts_with($name, 'oidc_reset_writer_') && (int) $value <= $now) {
                        unset($this->rows[$name]);
                        ++$removed;
                    }
                }
                return $removed;
            }
            $name = (string) $args[0];
            if (!isset($this->rows[$name])) {
                return 0;
            }
            unset($this->rows[$name]);
            return 1;
        }

        if (str_starts_with($sql, 'UPDATE')) {
            if (str_contains($sql, 'GREATEST')) {
                ++$this->renew_calls;
                [$expiry, $key, $now] = $args;
                if ($this->fail_renew_query_at === $this->renew_calls) {
                    return false;
                }
                if ($this->fail_renew_at === $this->renew_calls) {
                    return 0;
                }
                if (!isset($this->rows[$key]) || (int) $this->rows[$key] <= (int) $now) {
                    return 0;
                }
                $this->rows[$key] = (string) max((int) $expiry, (int) $this->rows[$key] + 1);
                return 1;
            }
            if (str_contains($sql, 'LEFT(option_value, 6)')) {
                $current = $this->rows[$args[1]] ?? '';
                if (!str_starts_with($current, 'reset:')) {
                    $this->rows[$args[1]] = (string) $args[0];
                    return 1;
                }
                return 0;
            }
            // Exact-value compare-and-swap used by reset release.
            [$new, $name, $old] = $args;
            if (($this->rows[$name] ?? null) !== (string) $old) {
                return 0;
            }
            $this->rows[$name] = (string) $new;
            return 1;
        }

        return 1;
    }

    public function get_var(string $sql)
    {
        $args = $this->last_args;
        $this->last_args = [];

        if (str_contains($sql, 'SELECT COUNT(*)')) {
            $live = 0;
            foreach ($this->rows as $name => $value) {
                if (str_starts_with($name, 'oidc_reset_writer_') && (int) $value > (int) $args[1]) {
                    ++$live;
                }
            }
            return (string) $live;
        }

        if ($this->fail_generation_reads) {
            return false;
        }

        return $this->rows[(string) $args[0]] ?? '0';
    }

    /** @return list<string> */
    public function writerRows(): array
    {
        return array_values(array_filter(
            array_keys($this->rows),
            static fn(string $name): bool => str_starts_with($name, 'oidc_reset_writer_')
        ));
    }
}

/**
 * Tests for the OIDC_Backchannel_Logout class.
 *
 * @covers OIDC_Backchannel_Logout
 */
class OIDCBackchannelLogoutTest extends OIDCTestCase
{
    /**
     * Mock OIDC_Client.
     *
     * @var OIDC_Client|Mockery\MockInterface
     */
    private $client;

    /**
     * Mock OIDC_Token_Manager.
     *
     * @var OIDC_Token_Manager|Mockery\MockInterface
     */
    private $token_manager;

    /**
     * Handler under test.
     *
     * @var OIDC_Backchannel_Logout
     */
    private OIDC_Backchannel_Logout $handler;

    private mixed $previous_wpdb = null;
    private LogoutResetFakeWpdb $db;

    /**
     * Set up test environment.
     */
    protected function setUp(): void
    {
        parent::setUp();

        WP_Session_Tokens::reset();

        $this->previous_wpdb = $GLOBALS['wpdb'] ?? null;
        $this->db = new LogoutResetFakeWpdb();
        $GLOBALS['wpdb'] = $this->db;

        $this->client = Mockery::mock(OIDC_Client::class);
        $this->token_manager = Mockery::mock(OIDC_Token_Manager::class);

        $this->handler = new OIDC_Backchannel_Logout($this->client, $this->token_manager);
    }

    protected function tearDown(): void
    {
        $GLOBALS['wpdb'] = $this->previous_wpdb;
        parent::tearDown();
    }

    /**
     * Stub user lookup by subject to resolve to the given user and allow cleanup.
     */
    private function stubSubjectUser(WP_User $user, array $tracked_sids = []): void
    {
        Functions\when('get_users')->alias(function ($args) use ($user) {
            return OIDC_User_Index::subject_index_key('user-123-abc') === $args['meta_key'] ? [$user] : [];
        });
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) use ($tracked_sids) {
            return 'oidc_subject' === $key ? 'user-123-abc' : ('oidc_sid_hash' === $key ? $tracked_sids : []);
        });
    }

    /**
     * Capture error_log output for the duration of a callback.
     */
    private function captureErrorLog(callable $run): string
    {
        $file = tempnam(sys_get_temp_dir(), 'oidc_logout_log_');
        $previous = ini_set('error_log', $file);
        try {
            $run();
        } finally {
            ini_set('error_log', (string) $previous);
        }
        $contents = (string) file_get_contents($file);
        unlink($file);
        return $contents;
    }

    /**
     * Build a WP_User with the given ID.
     *
     * @param int $id The user ID.
     * @return WP_User The user object.
     */
    private function makeUser(int $id): WP_User
    {
        $user = new WP_User();
        $user->ID = $id;
        return $user;
    }

    /**
     * Valid logout token claims identifying a user by sub.
     *
     * @param array<string, mixed> $overrides Claims to add or replace.
     * @return array<string, mixed> Logout token claims.
     */
    private function logoutClaims(array $overrides = []): array
    {
        return array_merge(
            [
                'iss' => 'https://idp.example.com',
                'aud' => 'test-client-id',
                'jti' => 'jti-1',
                'events' => ['http://schemas.openid.net/event/backchannel-logout' => []],
                'sub' => 'user-123-abc',
            ],
            $overrides
        );
    }

    /**
     * Test store_session_id stores the SHA-256 hash of the sid claim as a new
     * meta row, plus the indexed lookup row keyed by the hash.
     */
    public function testStoreSessionIdStoresHashedSid(): void
    {
        $added = [];
        $updated = [];
        Functions\when('get_user_meta')->justReturn([]);
        Functions\when('add_user_meta')->alias(function ($user_id, $key, $value) use (&$added) {
            $added[$key] = $value;
            return 1;
        });
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$updated) {
            $updated[$key] = $value;
            return true;
        });

        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-1']);

        $sid_hash = hash('sha256', 'idp-session-1');
        $this->assertSame($sid_hash, $added['oidc_sid_hash']);
        $this->assertArrayHasKey(OIDC_User_Index::sid_index_key($sid_hash), $updated);
    }

    /**
     * Test store_session_id appends a second concurrent session instead of overwriting.
     */
    public function testStoreSessionIdAppendsConcurrentSessions(): void
    {
        $added = [];
        $deleted = false;

        // A different IdP session is already tracked
        Functions\when('get_user_meta')->justReturn([hash('sha256', 'idp-session-1')]);
        Functions\when('update_user_meta')->justReturn(true);
        Functions\when('add_user_meta')->alias(function ($user_id, $key, $value) use (&$added) {
            $added[] = $value;
            return 2;
        });
        Functions\when('delete_user_meta')->alias(function () use (&$deleted) {
            $deleted = true;
            return true;
        });

        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-2']);

        $this->assertSame([hash('sha256', 'idp-session-2')], $added);
        $this->assertFalse($deleted, 'Existing session hashes must not be removed below the cap');
    }

    /**
     * Test store_session_id does not duplicate an already-tracked session,
     * while still (idempotently) asserting the indexed lookup row.
     */
    public function testStoreSessionIdSkipsDuplicateSid(): void
    {
        $added = false;
        $updated = [];
        Functions\when('get_user_meta')->justReturn([hash('sha256', 'idp-session-1')]);
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$updated) {
            $updated[] = $key;
            return true;
        });
        Functions\when('add_user_meta')->alias(function () use (&$added) {
            $added = true;
            return 1;
        });

        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-1']);

        $this->assertFalse($added);
        $this->assertSame(
            [OIDC_User_Index::sid_index_key(hash('sha256', 'idp-session-1'))],
            $updated,
            'Legacy rows written before the index existed must be healed on re-login'
        );
    }

    /**
     * Test store_session_id resets tracked hashes once the cap is reached,
     * removing the indexed lookup rows alongside the legacy rows.
     */
    public function testStoreSessionIdResetsAtCap(): void
    {
        $existing = [];
        for ($i = 0; $i < OIDC_Backchannel_Logout::MAX_TRACKED_SIDS; $i++) {
            $existing[] = hash('sha256', "idp-session-{$i}");
        }

        $deleted = [];
        $added = [];

        Functions\when('get_user_meta')->justReturn($existing);
        Functions\when('update_user_meta')->justReturn(true);
        Functions\when('delete_user_meta')->alias(function ($user_id, $key) use (&$deleted) {
            $deleted[] = $key;
            return true;
        });
        Functions\when('add_user_meta')->alias(function ($user_id, $key, $value) use (&$added) {
            $added[] = $value;
            return 1;
        });

        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-new']);

        $this->assertContains('oidc_sid_hash', $deleted);
        foreach ($existing as $stale_hash) {
            $this->assertContains(OIDC_User_Index::sid_index_key($stale_hash), $deleted);
        }
        $this->assertSame([hash('sha256', 'idp-session-new')], $added);
    }

    /**
     * Test store_session_id does nothing without a sid claim.
     */
    public function testStoreSessionIdSkipsWithoutSid(): void
    {
        $called = false;
        Functions\when('get_user_meta')->justReturn([]);
        Functions\when('add_user_meta')->alias(function () use (&$called) {
            $called = true;
            return 1;
        });

        OIDC_Backchannel_Logout::store_session_id(42, ['sub' => 'user-123-abc']);

        $this->assertFalse($called);
    }

    /**
     * Test store_session_id reports only newly inserted meta IDs in new_mids.
     */
    public function testStoreSessionIdReturnsNewMetaIdsReceipt(): void
    {
        Functions\when('get_user_meta')->justReturn([]);
        Functions\when('add_user_meta')->justReturn(101);
        Functions\when('update_user_meta')->justReturn(202);

        $new_mids = null;
        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-1'], $new_mids);

        $this->assertSame([101, 202], $new_mids);

        // True from update_user_meta (already-existing index row) and false from
        // failed writes must never appear in the receipt.
        Functions\when('update_user_meta')->justReturn(true);
        $new_mids = null;
        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-1'], $new_mids);
        $this->assertSame([101], $new_mids);
    }

    /**
     * Test store_session_id on re-authentication reports an index meta ID only
     * when the missing lookup row had to be inserted, and leaves the receipt
     * empty when no sid is present.
     */
    public function testStoreSessionIdReauthReceiptOnlyCapturesMissingIndex(): void
    {
        $sid_hash = hash('sha256', 'idp-session-1');
        Functions\when('get_user_meta')->justReturn([$sid_hash]);
        Functions\when('add_user_meta')->justReturn(303);

        // Missing index row: update_user_meta inserts it and returns its meta ID.
        Functions\when('update_user_meta')->justReturn(404);
        $new_mids = null;
        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-1'], $new_mids);
        $this->assertSame([404], $new_mids);

        // Already-indexed row: update_user_meta returns true, nothing inserted.
        Functions\when('update_user_meta')->justReturn(true);
        $new_mids = ['stale'];
        OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'idp-session-1'], $new_mids);
        $this->assertSame([], $new_mids);

        $new_mids = [999];
        OIDC_Backchannel_Logout::store_session_id(42, ['sub' => 'user-123-abc'], $new_mids);
        $this->assertSame([], $new_mids);
    }

    /**
     * Test handle_logout_token propagates token validation errors with no side effects.
     */
    public function testHandleLogoutTokenPropagatesValidationError(): void
    {
        $error = new WP_Error('oidc_error', 'Invalid logout token issuer.');
        $meta_deleted = false;

        Functions\when('delete_user_meta')->alias(function () use (&$meta_deleted) {
            $meta_deleted = true;
            return true;
        });

        $this->client
            ->shouldReceive('validate_logout_token')
            ->with('bad.token.here')
            ->once()
            ->andReturn($error);

        $this->token_manager->shouldNotReceive('clear_tokens');

        $result = $this->handler->handle_logout_token('bad.token.here');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertFalse($meta_deleted);
    }

    /**
     * Test handle_logout_token terminates sessions for a user matched by sub.
     */
    public function testHandleLogoutTokenTerminatesSessionsBySub(): void
    {
        $user = $this->makeUser(42);

        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims());

        // The indexed subject lookup finds the user; verification against the
        // authoritative oidc_subject row must pass for the hit to count.
        Functions\when('get_users')->alias(function ($args) use ($user) {
            return OIDC_User_Index::subject_index_key('user-123-abc') === $args['meta_key'] ? [$user] : [];
        });
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) {
            return 'oidc_subject' === $key ? 'user-123-abc' : [];
        });

        $deleted_meta = [];
        Functions\when('delete_user_meta')->alias(function ($user_id, $key) use (&$deleted_meta) {
            $deleted_meta[] = [$user_id, $key];
            return true;
        });

        $this->token_manager
            ->shouldReceive('clear_tokens')
            ->with(42)
            ->once();

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertTrue($result);
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertContains([42, 'oidc_sid_hash'], $deleted_meta);
    }

    /**
     * Test handle_logout_token still resolves users via the legacy
     * meta_value scan and lazily creates the indexed row on that hit.
     */
    public function testHandleLogoutTokenFallsBackToLegacySubjectRows(): void
    {
        $user = $this->makeUser(42);

        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims());

        // No indexed row exists yet - only the legacy value-bearing row.
        Functions\when('get_users')->alias(function ($args) use ($user) {
            if ('oidc_subject' === $args['meta_key'] && 'user-123-abc' === ($args['meta_value'] ?? null)) {
                return [$user];
            }
            return [];
        });
        Functions\when('get_user_meta')->alias(
            fn($user_id, $key, $single = false) => 'oidc_subject' === $key ? 'user-123-abc' : []
        );
        Functions\when('delete_user_meta')->justReturn(true);

        $indexed = [];
        Functions\when('update_user_meta')->alias(function ($user_id, $key, $value) use (&$indexed) {
            $indexed[] = [$user_id, $key];
            return true;
        });

        $this->token_manager
            ->shouldReceive('clear_tokens')
            ->with(42)
            ->once();

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertTrue($result);
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertContains(
            [42, OIDC_User_Index::subject_index_key('user-123-abc')],
            $indexed,
            'A legacy hit must lazily create the indexed row'
        );
    }

    /**
     * Test handle_logout_token terminates sessions for a user matched by sid only.
     */
    public function testHandleLogoutTokenTerminatesSessionsBySid(): void
    {
        $user = $this->makeUser(7);
        $claims = $this->logoutClaims(['sid' => 'idp-session-1']);
        unset($claims['sub']);

        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($claims);

        $sid_hash = hash('sha256', 'idp-session-1');

        // Indexed row exists and is confirmed by the legacy tracked hashes.
        Functions\when('get_users')->alias(function ($args) use ($user, $sid_hash) {
            return OIDC_User_Index::sid_index_key($sid_hash) === $args['meta_key'] ? [$user] : [];
        });
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) use ($sid_hash) {
            return 'oidc_sid_hash' === $key ? [$sid_hash] : [];
        });

        Functions\when('delete_user_meta')->justReturn(true);

        $this->token_manager
            ->shouldReceive('clear_tokens')
            ->with(7)
            ->once();

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertTrue($result);
        $this->assertSame([7], WP_Session_Tokens::$destroyed_user_ids);
    }

    /**
     * Test handle_logout_token rejects a token whose sub and sid identify different users.
     */
    public function testHandleLogoutTokenRejectsSubSidUserMismatch(): void
    {
        $sub_user = $this->makeUser(42);
        $sid_user = $this->makeUser(99);
        $meta_deleted = false;

        Functions\when('delete_user_meta')->alias(function () use (&$meta_deleted) {
            $meta_deleted = true;
            return true;
        });

        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims(['sid' => 'idp-session-1']));

        $sid_hash = hash('sha256', 'idp-session-1');

        Functions\when('get_users')->alias(function ($args) use ($sub_user, $sid_user, $sid_hash) {
            if (OIDC_User_Index::subject_index_key('user-123-abc') === $args['meta_key']) {
                return [$sub_user];
            }
            if (OIDC_User_Index::sid_index_key($sid_hash) === $args['meta_key']) {
                return [$sid_user];
            }
            return [];
        });
        Functions\when('get_user_meta')->alias(function ($user_id, $key, $single = false) use ($sid_hash) {
            if ('oidc_subject' === $key && 42 === $user_id) {
                return 'user-123-abc';
            }
            if ('oidc_sid_hash' === $key && 99 === $user_id) {
                return [$sid_hash];
            }
            return $single ? '' : [];
        });

        $this->token_manager->shouldNotReceive('clear_tokens');

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertFalse($meta_deleted);
        $this->assertSame([], $this->db->writerRows());
    }

    /**
     * Test handle_logout_token succeeds quietly when no user matches.
     *
     * A validly-signed token for an unknown subject returns 200 to avoid
     * confirming which subjects have accounts on this site.
     */
    public function testHandleLogoutTokenSucceedsWhenNoUserMatches(): void
    {
        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims());

        Functions\when('get_users')->justReturn([]);

        $this->token_manager->shouldNotReceive('clear_tokens');

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertTrue($result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([], $this->db->writerRows());
    }

    /**
     * A valid token arriving while a reset holds the claim still validates,
     * returns 200 (true) without cleanup, and leaves reset ownership intact.
     */
    public function testValidTokenDuringBusyResetReturnsTrueAfterValidationWithoutCleanup(): void
    {
        $reset_owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($reset_owner);

        $this->client
            ->shouldReceive('validate_logout_token')
            ->with('valid.token.here')
            ->once()
            ->andReturn($this->logoutClaims());

        $meta_deleted = false;
        Functions\when('delete_user_meta')->alias(function () use (&$meta_deleted) {
            $meta_deleted = true;
            return true;
        });
        $this->token_manager->shouldNotReceive('clear_tokens');

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertTrue($result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertFalse($meta_deleted);
        $this->assertSame([], $this->db->writerRows());
        $this->assertTrue(OIDC_Reset_Guard::end_reset($reset_owner));
    }

    /**
     * Validation errors are preserved even while a reset blocks writers.
     */
    public function testInvalidTokenDuringBusyResetStillReturnsWpError(): void
    {
        $reset_owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($reset_owner);
        $error = new WP_Error('oidc_error', 'Invalid logout token signature.');

        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($error);
        $this->token_manager->shouldNotReceive('clear_tokens');

        $result = $this->handler->handle_logout_token('forged.token.here');

        $this->assertSame($error, $result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([], $this->db->writerRows());
        $this->assertTrue(OIDC_Reset_Guard::end_reset($reset_owner));
    }

    /**
     * Deterministic delayed logout: the writer is acquired before validation and
     * expires during a slow validation before a full reset and a fresh post-reset
     * login. The expired writer fails renewal after validation, and the new
     * session and tokens survive untouched.
     */
    public function testDelayedLogoutAcrossResetLeavesNewSessionAndTokensUntouched(): void
    {
        Functions\when('delete_user_meta')->justReturn(true);

        $initial_gen = str_repeat('a', 32);
        $this->db->rows['oidc_reset_generation'] = $initial_gen;
        $this->db->rows['oidc_reset_writer_expired'] = (string) ( time() - 10 );

        WP_Session_Tokens::$sessions[42] = ['old-session' => ['expiration' => time() + 3600]];

        $lookups = 0;
        Functions\when('get_users')->alias(function () use (&$lookups) {
            ++$lookups;
            return [];
        });

        $reset_completed = false;
        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturnUsing(function () use (&$reset_completed) {
                // The writer was registered before validation; expire it while
                // validation is still in flight, before running the reset.
                $writer_keys = $this->db->writerRows();
                $this->assertNotEmpty($writer_keys, 'Writer row should be registered before validation');
                foreach ($writer_keys as $writer_key) {
                    $this->db->rows[$writer_key] = (string) ( time() - 10 );
                }

                $reset_owner = OIDC_Reset_Guard::begin_reset();
                if (null === $reset_owner) {
                    throw new \RuntimeException('Expected reset to acquire while logout is validating');
                }
                // Reset finishes; then a brand-new login authenticates under
                // the post-reset generation before validation returns.
                OIDC_Reset_Guard::end_reset($reset_owner);
                WP_Session_Tokens::$sessions[42] = ['new-session' => ['expiration' => time() + 3600]];
                $reset_completed = true;
                return $this->logoutClaims();
            });

        $this->token_manager->shouldNotReceive('clear_tokens');

        $result = null;
        $log = $this->captureErrorLog(function () use (&$result) {
            $result = $this->handler->handle_logout_token('delayed.token.here');
        });

        $this->assertTrue($result);
        $this->assertTrue($reset_completed);
        $this->assertNotSame($initial_gen, $this->db->rows['oidc_reset_generation']);
        $this->assertArrayHasKey('new-session', WP_Session_Tokens::$sessions[42] ?? []);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame(0, $lookups, 'Stale logout must stop before identity lookups');
        $this->assertSame([], $this->db->writerRows());
        $this->assertArrayNotHasKey('oidc_reset_writer_expired', $this->db->rows);
        $this->assertStringNotContainsString('terminated sessions', $log);
    }

    /**
     * A reset claim starting between generation() and begin_write() also skips
     * cleanup and leaves no orphaned writer row behind.
     */
    public function testResetClaimBeforeWriterInsertReturnsTrueWithoutCleanup(): void
    {
        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims());
        $this->token_manager->shouldNotReceive('clear_tokens');

        $lookups = 0;
        Functions\when('get_users')->alias(function () use (&$lookups) {
            ++$lookups;
            return [];
        });

        $this->db->after_writer_insert = static function (LogoutResetFakeWpdb $db): void {
            $db->rows['oidc_reset_generation'] = 'reset:' . ( time() + 600 ) . ':owner:nonce';
        };

        $result = $this->handler->handle_logout_token('valid.token.here');

        $this->assertTrue($result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame(0, $lookups);
        $this->assertSame([], $this->db->writerRows());
    }

    /**
     * Run logout with renew_write() returning 0 on the given 1-based renewal call
     * (1 = pre-lookup renewal, 2 = before destroy_all, 3 = before clear_tokens, ...).
     */
    private function runWithRenewalFailureAt(int $fail_at, array $tracked = []): \stdClass
    {
        $state = new \stdClass();
        $state->cleared = 0;
        $state->deleted = [];

        $this->stubSubjectUser($this->makeUser(42), $tracked);
        Functions\when('delete_user_meta')->alias(function ($uid, $key) use ($state) {
            $state->deleted[] = $key;
            return true;
        });

        $this->client
            ->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims());
        $this->token_manager
            ->shouldReceive('clear_tokens')
            ->zeroOrMoreTimes()
            ->andReturnUsing(function () use ($state) {
                ++$state->cleared;
            });

        $this->db->fail_renew_at = $fail_at;

        $state->log = $this->captureErrorLog(function () use ($state) {
            $state->result = $this->handler->handle_logout_token('valid.token.here');
        });

        return $state;
    }

    public function testRenewalLossBeforeLookupsSkipsLookupsAndReleasesWriter(): void
    {
        $lookups = 0;
        Functions\when('get_users')->alias(function () use (&$lookups) {
            ++$lookups;
            return [];
        });
        $this->client->shouldReceive('validate_logout_token')->once()->andReturn($this->logoutClaims());
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->db->fail_renew_at = 1;

        $log = $this->captureErrorLog(function () use (&$result) {
            $result = $this->handler->handle_logout_token('valid.token.here');
        });

        $this->assertTrue($result);
        $this->assertSame(0, $lookups);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $log);
    }

    public function testRenewalLossBeforeDestroyAllSkipsCleanupAndReleasesWriter(): void
    {
        $state = $this->runWithRenewalFailureAt(2);

        $this->assertTrue($state->result);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame(0, $state->cleared);
        $this->assertSame([], $state->deleted);
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $state->log);
    }

    public function testRenewalLossBeforeClearTokensStopsBeforeTokensAndMeta(): void
    {
        $state = $this->runWithRenewalFailureAt(3);

        $this->assertTrue($state->result);
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame(0, $state->cleared);
        $this->assertSame([], $state->deleted);
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $state->log);
    }

    public function testRenewalLossBeforeSidDeletionStopsBeforeMetaAndIndex(): void
    {
        $hashes = [hash('sha256', 'sid-1'), hash('sha256', 'sid-2')];
        $state = $this->runWithRenewalFailureAt(4, $hashes);

        $this->assertTrue($state->result);
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame(1, $state->cleared);
        $this->assertSame([], $state->deleted);
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $state->log);
    }

    public function testRenewalLossDuringUnindexStopsRemainingUnindexesAndReleases(): void
    {
        $hash1 = hash('sha256', 'sid-1');
        $hash2 = hash('sha256', 'sid-2');
        // Renewals: 1 pre-lookup, 2 destroy_all, 3 clear_tokens, 4 legacy delete,
        // 5 first unindex (succeeds), 6 second unindex (fails).
        $state = $this->runWithRenewalFailureAt(6, [$hash1, $hash2]);

        $this->assertTrue($state->result);
        $this->assertSame(1, $state->cleared);
        $this->assertSame(
            ['oidc_sid_hash', OIDC_User_Index::sid_index_key($hash1)],
            $state->deleted
        );
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $state->log);
    }

    /**
     * Writer slot is released after a full successful cleanup including all
     * unindex renewals.
     */
    public function testWriterReleasedAfterFullCleanupWithUnindex(): void
    {
        $hash1 = hash('sha256', 'sid-1');
        $hash2 = hash('sha256', 'sid-2');
        $user = $this->makeUser(42);
        $this->stubSubjectUser($user, [$hash1, $hash2]);

        $deleted = [];
        Functions\when('delete_user_meta')->alias(function ($uid, $key) use (&$deleted) {
            $deleted[] = $key;
            return true;
        });
        $this->client->shouldReceive('validate_logout_token')->once()->andReturn($this->logoutClaims());
        $this->token_manager->shouldReceive('clear_tokens')->with(42)->once();

        $this->assertTrue($this->handler->handle_logout_token('valid.token.here'));
        $this->assertSame(
            ['oidc_sid_hash', OIDC_User_Index::sid_index_key($hash1), OIDC_User_Index::sid_index_key($hash2)],
            $deleted
        );
        $this->assertSame([], $this->db->writerRows());
    }

    public function testInvalidTokenAfterWriterAcquiredReleasesWriterRow(): void
    {
        $error = new WP_Error('oidc_error', 'Bad signature.');
        $this->client->shouldReceive('validate_logout_token')->once()->andReturn($error);

        $this->assertSame($error, $this->handler->handle_logout_token('bad.token.here'));
        $this->assertSame([], $this->db->writerRows());
    }

    public function testUnavailableOrIncompatibleDatabaseReturnsResetUnavailableWithoutValidating(): void
    {
        $this->client->shouldNotReceive('validate_logout_token');
        $this->token_manager->shouldNotReceive('clear_tokens');

        foreach ([null, new \stdClass()] as $broken_db) {
            $GLOBALS['wpdb'] = $broken_db;
            $result = null;
            $log = $this->captureErrorLog(function () use (&$result) {
                $result = $this->handler->handle_logout_token('unavailable.secret-token');
            });

            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_reset_unavailable', $result->get_error_code());
            $this->assertStringNotContainsString('unavailable.secret-token', $log);
            $this->assertStringNotContainsString('terminated sessions', $log);
        }
    }

    public function testFailedGenerationReadReturnsUnavailableAndRetrySucceedsAfterRecovery(): void
    {
        $this->db->fail_generation_reads = true;
        $this->client->shouldReceive('validate_logout_token')
            ->with('retry.after.read.fail')
            ->once()
            ->andReturn($this->logoutClaims());
        Functions\when('get_users')->justReturn([]);
        Functions\when('delete_user_meta')->justReturn(true);
        $this->token_manager->shouldNotReceive('clear_tokens');

        $first = null;
        $log = $this->captureErrorLog(function () use (&$first) {
            $first = $this->handler->handle_logout_token('retry.after.read.fail');
        });

        $this->assertInstanceOf(WP_Error::class, $first);
        $this->assertSame('oidc_reset_unavailable', $first->get_error_code());
        $this->assertStringNotContainsString('retry.after.read.fail', $log);
        $this->assertSame([], $this->db->writerRows());

        // Same token retried once the database read recovers: JTI was not consumed.
        $this->db->fail_generation_reads = false;
        $this->assertTrue($this->handler->handle_logout_token('retry.after.read.fail'));
        $this->assertSame([], $this->db->writerRows());
    }

    public function testWriterInsertQueryFailureReturnsUnavailableAndRetrySucceedsAfterRecovery(): void
    {
        $this->db->fail_inserts = true;
        $this->client->shouldReceive('validate_logout_token')
            ->with('retry.after.insert.fail')
            ->once()
            ->andReturn($this->logoutClaims());
        Functions\when('get_users')->justReturn([]);
        Functions\when('delete_user_meta')->justReturn(true);
        $this->token_manager->shouldNotReceive('clear_tokens');

        $first = null;
        $log = $this->captureErrorLog(function () use (&$first) {
            $first = $this->handler->handle_logout_token('retry.after.insert.fail');
        });

        $this->assertInstanceOf(WP_Error::class, $first);
        $this->assertSame('oidc_reset_unavailable', $first->get_error_code());
        $this->assertStringNotContainsString('retry.after.insert.fail', $log);
        $this->assertSame([], $this->db->writerRows());

        $this->db->fail_inserts = false;
        $this->assertTrue($this->handler->handle_logout_token('retry.after.insert.fail'));
        $this->assertSame([], $this->db->writerRows());
    }

    public function testWriterInsertZeroReturnsUnavailableWithoutValidationOrCleanup(): void
    {
        $this->db->zero_insert = true;
        $this->client->shouldNotReceive('validate_logout_token');
        $this->token_manager->shouldNotReceive('clear_tokens');
        Functions\when('get_users')->justReturn([]);

        $result = null;
        $this->captureErrorLog(function () use (&$result) {
            $result = $this->handler->handle_logout_token('valid.token.here');
        });

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_reset_unavailable', $result->get_error_code());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([], $this->db->writerRows());
    }

    public function testRenewalQueryFailureBeforeLookupsReturnsUnavailableAndReleasesWriter(): void
    {
        $lookups = 0;
        Functions\when('get_users')->alias(function () use (&$lookups) {
            ++$lookups;
            return [];
        });
        $this->client->shouldReceive('validate_logout_token')->once()->andReturn($this->logoutClaims());
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->db->fail_renew_query_at = 1;

        $result = null;
        $log = $this->captureErrorLog(function () use (&$result) {
            $result = $this->handler->handle_logout_token('renew.fail.token');
        });

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_reset_unavailable', $result->get_error_code());
        $this->assertSame(0, $lookups);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $log);
        $this->assertStringNotContainsString('renew.fail.token', $log);
    }

    public function testRenewalQueryFailureBeforeDestroyAllReturnsUnavailable(): void
    {
        Functions\when('delete_user_meta')->justReturn(true);
        $this->stubSubjectUser($this->makeUser(42));
        $this->client->shouldReceive('validate_logout_token')
            ->once()
            ->andReturn($this->logoutClaims());
        $this->token_manager->shouldNotReceive('clear_tokens');

        $this->db->fail_renew_query_at = 2;
        $result = null;
        $log = $this->captureErrorLog(function () use (&$result) {
            $result = $this->handler->handle_logout_token('renew.fail.destroy');
        });

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_reset_unavailable', $result->get_error_code());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([], $this->db->writerRows());
        $this->assertStringNotContainsString('terminated sessions', $log);
    }
}
