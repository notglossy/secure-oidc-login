<?php
/**
 * Tests for OIDC_Reset_Guard.
 *
 * @package SecureOIDCLogin\Tests\Unit\User
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\User;

use OIDC_Reset_Guard;
use SecureOIDCLogin\Tests\OIDCTestCase;
use stdClass;

/**
 * Stateful $wpdb drop-in stand-in (intentionally does not extend wpdb).
 *
 * @internal
 */
class ResetGuardFakeWpdb
{
    public string $options = 'wp_options';
    public string $last_error = '';

    /** @var array<string, string> */
    public array $rows = [];

    /** @var array<int, array{method: string, sql: string, args: array}> */
    public array $calls = [];

    /** @var array<int, mixed> */
    private array $last_args = [];

    public bool $fail_insert = false;
    public bool $zero_insert = false;
    public bool $fail_update = false;
    public int $update_failures_remaining = 0;
    public bool $fail_generation = false;
    public bool $override_count = false;
    public mixed $count_value = '0';
    public $before_generation_read = null;

    public function prepare(string $query, ...$args): string
    {
        $this->last_args = $args;
        return $query;
    }

    public function query(string $sql)
    {
        $args = $this->last_args;
        $this->last_args = [];
        $this->calls[] = ['method' => 'query', 'sql' => $sql, 'args' => $args];

        if (str_starts_with($sql, 'INSERT IGNORE')) {
            if ($this->fail_insert) {
                return false;
            }
            $name = $args[0];
            if (isset($this->rows[$name]) || $this->zero_insert) {
                return 0;
            }
            $this->rows[$name] = (string) $args[1];
            return 1;
        }

        if (str_starts_with($sql, 'DELETE')) {
            if (str_contains($sql, 'LIMIT')) {
                $removed = 0;
                foreach ($this->rows as $name => $value) {
                    if ($removed >= 100) {
                        break;
                    }
                    if (str_starts_with($name, 'oidc_reset_writer_') && (int) $value <= (int) $args[1]) {
                        unset($this->rows[$name]);
                        ++$removed;
                    }
                }
                return $removed;
            }
            $name = $args[0];
            if (!isset($this->rows[$name])) {
                return 0;
            }
            unset($this->rows[$name]);
            return 1;
        }

        if (str_starts_with($sql, 'UPDATE')) {
            if ($this->update_failures_remaining > 0) {
                --$this->update_failures_remaining;
                return false;
            }
            if ($this->fail_update) {
                return false;
            }
            if (str_contains($sql, 'GREATEST')) {
                [$expiry, $key, $now] = $args;
                if (($this->rows[$key] ?? 0) <= $now) {
                    return 0;
                }
                $this->rows[$key] = (string) max($expiry, (int) $this->rows[$key] + 1);
                return 1;
            }
            $new  = $args[0];
            $name = $args[1];
            if (!isset($this->rows[$name])) {
                return 0;
            }
            if (str_contains($sql, 'LEFT(option_value, 6)')) {
                $current = $this->rows[$name];
                $expiry  = (int) (explode(':', $current)[1] ?? 0);
                if (!str_starts_with($current, 'reset:') || $expiry <= (int) $args[3]) {
                    $this->rows[$name] = $new;
                    return 1;
                }
                return 0;
            }
            if ($this->rows[$name] === (string) $args[2]) {
                $this->rows[$name] = $new;
                return 1;
            }
            return 0;
        }

        return 1;
    }

    public function get_var(string $sql)
    {
        $args = $this->last_args;
        $this->last_args = [];
        $this->calls[] = ['method' => 'get_var', 'sql' => $sql, 'args' => $args];

        if (str_contains($sql, 'SELECT COUNT(*)')) {
            if ($this->override_count) {
                return $this->count_value;
            }
            $live = 0;
            foreach ($this->rows as $name => $value) {
                if (str_starts_with($name, 'oidc_reset_writer_') && (int) $value > (int) $args[1]) {
                    ++$live;
                }
            }
            return (string) $live;
        }

        if (is_callable($this->before_generation_read)) {
            $hook = $this->before_generation_read;
            $this->before_generation_read = null;
            $hook($this);
        }
        if ($this->fail_generation) {
            return null;
        }
        return $this->rows[$args[0]] ?? '0';
    }

    public function writerRows(): array
    {
        return array_filter(
            array_keys($this->rows),
            static fn(string $name): bool => str_starts_with($name, 'oidc_reset_writer_')
        );
    }
}

/**
 * @covers OIDC_Reset_Guard
 */
class OIDCResetGuardTest extends OIDCTestCase
{
    private mixed $original_wpdb = null;
    private ResetGuardFakeWpdb $db;

    protected function setUp(): void
    {
        parent::setUp();
        $this->original_wpdb = $GLOBALS['wpdb'] ?? null;
        $this->db = new ResetGuardFakeWpdb();
        $GLOBALS['wpdb'] = $this->db;
    }

    protected function tearDown(): void
    {
        $GLOBALS['wpdb'] = $this->original_wpdb;
        parent::tearDown();
    }

    public function testOnlyLiveWritersCanRenew(): void
    {
        $owner = OIDC_Reset_Guard::begin_write();
        $key = 'oidc_reset_writer_' . $owner;
        $this->assertTrue(OIDC_Reset_Guard::renew_write($owner));
        $this->assertNull(OIDC_Reset_Guard::begin_reset());
        $this->db->rows[$key] = (string) time();
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner));
        $reset = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($reset);
        OIDC_Reset_Guard::end_reset($reset);
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner));
        $this->assertArrayNotHasKey($key, $this->db->rows);
        $GLOBALS['wpdb'] = null;
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner));
    }

    public function testDirectAccessStopsBeforeReturningToCaller(): void
    {
        // ABSPATH is already defined in the test runner. Execute the actual
        // entry point in a clean process and forward its PCOV data on shutdown.
        $script = <<<'PHP'
        $collect = function_exists('pcov\start') && ini_get('pcov.enabled');
        if ($collect) {
            pcov\start();
        }
        register_shutdown_function(static function () use ($collect) {
            echo json_encode($collect ? pcov\collect() : [], JSON_THROW_ON_ERROR);
        });
        require $argv[1];
        exit(1);
        PHP;
        $file = dirname(__DIR__, 3) . '/includes/class-oidc-reset-guard.php';
        $process = proc_open([PHP_BINARY, '-r', $script, $file], [1 => ['pipe', 'w']], $pipes);
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $this->assertSame(0, proc_close($process), 'Direct access must exit inside the guard');
        $data = json_decode($output, true, 512, JSON_THROW_ON_ERROR);
        $coverage = \PHPUnit\Runner\CodeCoverage::instance();
        if ($data && $coverage->isActive()) {
            $coverage->codeCoverage()->append(
                \SebastianBergmann\CodeCoverage\Data\RawCodeCoverageData::fromXdebugWithoutPathCoverage($data)
            );
        }
    }

    public function test_generation_defaults_to_zero_and_handles_idle_busy_and_error(): void
    {
        $this->assertNotInstanceOf(\wpdb::class, $this->db);
        $this->assertSame('0', OIDC_Reset_Guard::generation());

        $this->db->rows['oidc_reset_generation'] = '0123456789abcdef0123456789abcdef';
        $this->assertSame('0123456789abcdef0123456789abcdef', OIDC_Reset_Guard::generation());

        $this->db->rows['oidc_reset_generation'] = 'reset:' . (time() + 600) . ':owner:nonce';
        $this->assertNull(OIDC_Reset_Guard::generation());

        $this->db->rows['oidc_reset_generation'] = '0';
        $this->assertSame('0', OIDC_Reset_Guard::generation());

        $this->db->fail_generation = true;
        $this->assertNull(OIDC_Reset_Guard::generation());
    }

    public function test_writer_lifecycle_and_expected_generation_enforcement(): void
    {
        $owner = OIDC_Reset_Guard::begin_write('0');
        $this->assertIsString($owner);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $owner);
        $key = 'oidc_reset_writer_' . $owner;
        $this->assertArrayHasKey($key, $this->db->rows);
        $expiry = (int) $this->db->rows[$key];
        $this->assertGreaterThanOrEqual(time() + 299, $expiry);
        $this->assertLessThanOrEqual(time() + 300, $expiry);

        // Mismatched expected generation refuses and cleans its own writer row.
        $this->assertNull(OIDC_Reset_Guard::begin_write('stale-generation'));
        $this->assertCount(1, $this->db->writerRows());

        OIDC_Reset_Guard::end_write($owner);
        $this->assertSame([], $this->db->writerRows());

        // Null expected generation accepts whatever idle generation is current.
        $this->db->rows['oidc_reset_generation'] = 'fedcba9876543210fedcba9876543210';
        $second = OIDC_Reset_Guard::begin_write();
        $this->assertIsString($second);
        OIDC_Reset_Guard::end_write($second);
        $this->assertSame([], $this->db->writerRows());
    }

    public function test_writer_backs_off_and_cleans_row_if_reset_claims_after_insert(): void
    {
        $this->db->before_generation_read = static function (ResetGuardFakeWpdb $db): void {
            // Concurrent reset claimed the gate after this writer inserted its row.
            $db->rows['oidc_reset_generation'] = 'reset:' . (time() + 600) . ':otherowner:nonce';
        };

        $this->assertNull(OIDC_Reset_Guard::begin_write('0'));
        $this->assertSame([], $this->db->writerRows());

        // Once the reset releases to a new idle generation, fresh writers proceed.
        $this->db->rows['oidc_reset_generation'] = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $this->assertIsString(OIDC_Reset_Guard::begin_write('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'));
    }

    public function test_reset_excludes_writers_while_active_and_rotates_generation_on_end(): void
    {
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $this->assertNull(OIDC_Reset_Guard::generation());
        $this->assertNull(OIDC_Reset_Guard::begin_reset());

        // A writer arriving during the claim inserts a row, sees busy, and removes it.
        $this->assertNull(OIDC_Reset_Guard::begin_write('0'));
        $this->assertSame([], $this->db->writerRows());
        $this->assertNull(OIDC_Reset_Guard::begin_write());

        OIDC_Reset_Guard::end_reset($owner);
        OIDC_Reset_Guard::end_reset($owner);
        $new_gen = OIDC_Reset_Guard::generation();
        $this->assertIsString($new_gen);
        $this->assertNotSame('0', $new_gen);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $new_gen);

        // Pre-reset generation token '0' can no longer be used by a stale writer.
        $this->assertNull(OIDC_Reset_Guard::begin_write('0'));
        $writer = OIDC_Reset_Guard::begin_write($new_gen);
        $this->assertIsString($writer);
        OIDC_Reset_Guard::end_write($writer);
        $this->assertSame([], $this->db->writerRows());
    }

    public function test_reset_aborts_busy_when_live_writer_exists_and_releases_claim(): void
    {
        $writer = OIDC_Reset_Guard::begin_write('0');
        $this->assertIsString($writer);

        $this->assertNull(OIDC_Reset_Guard::begin_reset());
        // Claim was released back to an idle generation and live writer row kept.
        $this->assertIsString(OIDC_Reset_Guard::generation());
        $this->assertCount(1, $this->db->writerRows());
        $claim_writes = array_filter(
            $this->db->calls,
            static fn(array $call): bool => $call['method'] === 'query'
                && str_starts_with($call['sql'], 'UPDATE')
                && $call['args'][1] === 'oidc_reset_generation'
        );
        $this->assertNotEmpty($claim_writes);

        OIDC_Reset_Guard::end_write($writer);
        $this->assertSame([], $this->db->writerRows());
        $after = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($after);
        OIDC_Reset_Guard::end_reset($after);
    }

    public function test_expired_writers_do_not_block_reset_and_gc_is_bounded(): void
    {
        $now = time();
        for ($i = 0; $i < 105; ++$i) {
            $this->db->rows[sprintf('oidc_reset_writer_expired%03d', $i)] = (string) ($now - 10);
        }
        $this->db->rows['oidcXresetXwriterXdecoy'] = (string) ($now - 10);

        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        // 100 expired rows swept by the bounded DELETE ... LIMIT 100; 5 remain.
        $this->assertCount(5, $this->db->writerRows());
        $this->assertArrayHasKey('oidcXresetXwriterXdecoy', $this->db->rows);
        OIDC_Reset_Guard::end_reset($owner);

        $like_args = array_values(array_filter(
            array_column($this->db->calls, 'args'),
            static fn(array $args): bool => ($args[0] ?? null) === 'oidc\\_reset\\_writer\\_%'
        ));
        $this->assertCount(2, $like_args, 'Both GC and live COUNT bind escaped LIKE prefix via %s');
    }

    public function test_begin_write_sweep_is_deterministic_via_sampler_seam(): void
    {
        $sweep = new \ReflectionMethod(OIDC_Reset_Guard::class, 'maybe_sweep_expired_writers');
        $now = time();
        for ($i = 0; $i < 105; ++$i) {
            $this->db->rows[sprintf('oidc_reset_writer_expired%03d', $i)] = (string) ($now - 10);
        }
        $live_key = 'oidc_reset_writer_live';
        $this->db->rows[$live_key] = (string) ($now + 60);
        $this->db->rows['oidcXresetXwriterXdecoy'] = (string) ($now - 10);
        $this->db->rows['oidc_reset_other_option'] = (string) ($now - 10);

        $sweeps = fn(): array => array_values(array_filter(
            $this->db->calls,
            static fn(array $call): bool => $call['method'] === 'query'
                && str_starts_with($call['sql'], 'DELETE FROM wp_options WHERE option_name LIKE %s')
        ));

        // Skipped sample: no DELETE runs and every row remains.
        $sweep->invoke(null, false, static fn(int $min, int $max): int => 2);
        $this->assertSame([], $sweeps());
        $this->assertCount(105, array_filter(array_keys($this->db->rows), static fn(string $k): bool => str_starts_with($k, 'oidc_reset_writer_expired')));

        // CSPRNG failure fails soft without throwing or sweeping.
        $sweep->invoke(null, false, static function (int $min, int $max): int {
            throw new \RuntimeException('CSPRNG unavailable');
        });
        $this->assertSame([], $sweeps());

        // Selected sample sweeps at most 100 expired writer rows.
        $sweep->invoke(null, false, static fn(int $min, int $max): int => 1);
        $queries = $sweeps();
        $this->assertCount(1, $queries);
        $this->assertStringContainsString('CAST(option_value AS UNSIGNED) <= %d LIMIT 100', $queries[0]['sql']);
        $this->assertSame('oidc\\_reset\\_writer\\_%', $queries[0]['args'][0]);
        $expiredLeft = array_filter(array_keys($this->db->rows), static fn(string $k): bool => str_starts_with($k, 'oidc_reset_writer_expired'));
        $this->assertCount(5, $expiredLeft, 'Expired rows beyond LIMIT 100 remain');
        $this->assertArrayHasKey($live_key, $this->db->rows, 'Live writer rows are untouched');
        $this->assertArrayHasKey('oidcXresetXwriterXdecoy', $this->db->rows, 'Unescaped LIKE decoy names are untouched');
        $this->assertArrayHasKey('oidc_reset_other_option', $this->db->rows, 'Unrelated options are untouched');

        // begin_write uses the helper before insertion without disturbing live writers.
        $owner = OIDC_Reset_Guard::begin_write('0');
        $this->assertIsString($owner);
        $this->assertArrayHasKey($live_key, $this->db->rows);
        $this->assertArrayHasKey('oidcXresetXwriterXdecoy', $this->db->rows);

        // Missing database exits before sampling.
        $GLOBALS['wpdb'] = null;
        $sweep->invoke(null, false, static function (int $min, int $max): int {
            throw new \RuntimeException('sampler must not run without database');
        });
        $this->addToAssertionCount(1);
    }

    public function test_expired_reset_claim_can_be_taken_over_without_stale_release_or_renew(): void
    {
        $first = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($first);
        $this->assertTrue(OIDC_Reset_Guard::renew_reset($first));

        // Force first claim past expiry so a second reset takes it over via guarded UPDATE.
        $this->db->rows['oidc_reset_generation'] = 'reset:' . (time() - 5) . ':stale:nonce';
        $second = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($second);
        $this->assertNotSame($first, $second);
        $current = $this->db->rows['oidc_reset_generation'];

        // Stale owner's end/renew can never modify the current owner's claim.
        OIDC_Reset_Guard::end_reset($first);
        $this->assertSame($current, $this->db->rows['oidc_reset_generation']);
        $this->assertFalse(OIDC_Reset_Guard::renew_reset($first));
        $this->assertFalse(OIDC_Reset_Guard::renew_reset('unknown-owner'));
        $this->assertSame($current, $this->db->rows['oidc_reset_generation']);

        OIDC_Reset_Guard::end_reset($second);
        $this->assertIsString(OIDC_Reset_Guard::generation());
        $this->assertNotSame('reset:', substr((string) OIDC_Reset_Guard::generation(), 0, 6));
    }

    public function test_expired_claim_recovers_generation_and_blocks_renewal(): void
    {
        $expired = 'reset:' . (time() - 30) . ':deadowner:nonce';
        $this->db->rows['oidc_reset_generation'] = $expired;

        $recovered = OIDC_Reset_Guard::generation();
        $this->assertIsString($recovered);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $recovered);
        $this->assertSame($recovered, OIDC_Reset_Guard::generation(), 'Recovery value is deterministic');

        // Writers can register and match the recovered idle generation after a crash.
        $writer = OIDC_Reset_Guard::begin_write($recovered);
        $this->assertIsString($writer);
        OIDC_Reset_Guard::end_write($writer);

        // Backdate a tracked claim's stored value to already expired: renew must refuse.
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $old_expired = 'reset:' . (time() - 5) . ':' . $owner . ':oldnonce';
        $prop = new \ReflectionProperty(OIDC_Reset_Guard::class, 'claims');
        $claims = $prop->getValue();
        $claims[$owner] = $old_expired;
        $prop->setValue(null, $claims);
        $this->db->rows['oidc_reset_generation'] = $old_expired;

        $this->assertFalse(OIDC_Reset_Guard::renew_reset($owner));
        $this->assertSame($old_expired, $this->db->rows['oidc_reset_generation']);
        OIDC_Reset_Guard::end_reset($owner);
    }

    public function test_renew_reset_changes_value_even_within_same_second(): void
    {
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $before = $this->db->rows['oidc_reset_generation'];

        $this->assertTrue(OIDC_Reset_Guard::renew_reset($owner));
        $after = $this->db->rows['oidc_reset_generation'];
        $this->assertNotSame($before, $after);
        $this->assertStringStartsWith('reset:', $after);

        // Lost claim (row changed externally) makes renew fail closed.
        $this->db->rows['oidc_reset_generation'] = '0123456789abcdef0123456789abcdef';
        $this->assertFalse(OIDC_Reset_Guard::renew_reset($owner));
        OIDC_Reset_Guard::end_reset($owner);
    }

    public function test_database_failures_and_unusable_wpdb_fail_closed(): void
    {
        $this->db->fail_insert = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write('0'));
        $this->assertNull(OIDC_Reset_Guard::begin_reset());

        $this->db->fail_insert = false;
        $this->db->zero_insert = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write('0'));
        $this->assertSame([], $this->db->writerRows());
        $deletes = array_filter(
            $this->db->calls,
            static fn(array $call): bool => $call['method'] === 'query' && str_starts_with($call['sql'], 'DELETE FROM wp_options WHERE option_name = %s')
        );
        $this->assertCount(0, $deletes, 'Writer INSERT !== 1 must never delete an unowned row');

        $this->db->zero_insert = false;
        $this->db->fail_generation = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write());
        $this->assertSame([], $this->db->writerRows(), 'Failed generation read cleans up inserted writer row');

        $this->db->fail_generation = false;
        foreach (['4', null, false] as $bad_count) {
            $this->db->override_count = true;
            $this->db->count_value = $bad_count;
            $this->assertNull(OIDC_Reset_Guard::begin_reset());
            $gen = $this->db->rows['oidc_reset_generation'] ?? '';
            $this->assertStringStartsNotWith('reset:', $gen, 'Busy/failed count releases exclusive claim');
        }

        $this->db->override_count = false;
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $this->db->fail_update = true;
        $this->assertFalse(OIDC_Reset_Guard::renew_reset($owner));

        // Duck-typed guard rejects objects lacking the expected $wpdb surface.
        $GLOBALS['wpdb'] = new stdClass();
        $this->assertNull(OIDC_Reset_Guard::generation());
        $this->assertNull(OIDC_Reset_Guard::begin_write());
        $this->assertNull(OIDC_Reset_Guard::begin_reset());
        $this->assertFalse(OIDC_Reset_Guard::renew_reset('anything'));
        OIDC_Reset_Guard::end_write('anything');
        OIDC_Reset_Guard::end_reset('anything');
        $this->addToAssertionCount(1);
    }

    /**
     * @return array<int, array{method: string, sql: string, args: array}>
     */
    private function releaseCalls(): array
    {
        return array_values(array_filter(
            $this->db->calls,
            static fn(array $call): bool => $call['method'] === 'query'
                && str_starts_with($call['sql'], 'UPDATE')
                && str_contains($call['sql'], 'AND option_value = %s')
                && !str_starts_with((string) ($call['args'][0] ?? ''), 'reset:')
        ));
    }

    public function test_end_reset_retries_transient_failure_once_with_same_claim(): void
    {
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $claim = $this->db->rows['oidc_reset_generation'];
        $this->db->update_failures_remaining = 1;

        $this->assertTrue(OIDC_Reset_Guard::end_reset($owner));
        $calls = $this->releaseCalls();
        $this->assertCount(2, $calls);
        $this->assertSame($calls[0]['sql'], $calls[1]['sql']);
        $this->assertSame($claim, $calls[0]['args'][2]);
        $this->assertSame($claim, $calls[1]['args'][2], 'Retry compares against the exact same owned claim');
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $this->db->rows['oidc_reset_generation']);

        // Ownership was discarded after release: a second end_reset is a no-op.
        $this->assertTrue(OIDC_Reset_Guard::end_reset($owner));
        $this->assertCount(2, $this->releaseCalls());
    }

    public function test_end_reset_persistent_failure_retains_ownership_until_db_recovers(): void
    {
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $claim = $this->db->rows['oidc_reset_generation'];
        $this->db->fail_update = true;

        $this->assertFalse(OIDC_Reset_Guard::end_reset($owner));
        $this->assertCount(2, $this->releaseCalls(), 'Persistent failure retries exactly once');
        $this->assertSame($claim, $this->db->rows['oidc_reset_generation'], 'Durable claim remains when release UPDATE fails');

        // Ownership was retained in memory, so release succeeds once DB recovers.
        $this->db->fail_update = false;
        $this->assertTrue(OIDC_Reset_Guard::end_reset($owner));
        $calls = $this->releaseCalls();
        $this->assertCount(3, $calls);
        $this->assertSame($claim, $calls[2]['args'][2]);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $this->db->rows['oidc_reset_generation']);
    }

    public function test_end_reset_unmatched_claim_discards_ownership_without_retry_or_touching_successor(): void
    {
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $successor = 'reset:' . (time() + 600) . ':successor:nonce';
        $this->db->rows['oidc_reset_generation'] = $successor;

        $this->assertTrue(OIDC_Reset_Guard::end_reset($owner));
        $this->assertCount(1, $this->releaseCalls(), 'Unmatched CAS (0 rows) must not be retried');
        $this->assertSame($successor, $this->db->rows['oidc_reset_generation'], 'Successor claim is never disturbed');
        $this->assertTrue(OIDC_Reset_Guard::end_reset($owner));
        $this->assertCount(1, $this->releaseCalls(), 'Ownership was discarded after confirmed ownership loss');
    }

    public function test_end_reset_without_database_returns_false_and_keeps_claim(): void
    {
        $owner = OIDC_Reset_Guard::begin_reset();
        $this->assertIsString($owner);
        $GLOBALS['wpdb'] = null;

        $this->assertFalse(OIDC_Reset_Guard::end_reset($owner));

        $GLOBALS['wpdb'] = $this->db;
        $this->assertTrue(OIDC_Reset_Guard::end_reset($owner));
        $this->assertCount(1, $this->releaseCalls());
    }

    public function test_busy_reset_abort_uses_same_retrying_release_logic(): void
    {
        $this->db->override_count = true;
        $this->db->count_value = '2';
        $this->db->update_failures_remaining = 1;

        $this->assertNull(OIDC_Reset_Guard::begin_reset());
        $this->assertCount(2, $this->releaseCalls(), 'Busy abort release retries one transient failure');
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $this->db->rows['oidc_reset_generation']);
    }

    public function test_generation_failed_flag_distinguishes_db_errors_from_active_claims(): void
    {
        $failed = true;
        $this->assertSame('0', OIDC_Reset_Guard::generation($failed));
        $this->assertFalse($failed, 'Successful read clears a previously set failure flag');

        $this->db->rows['oidc_reset_generation'] = 'reset:' . (time() + 600) . ':owner:nonce';
        $this->assertNull(OIDC_Reset_Guard::generation($failed));
        $this->assertFalse($failed, 'Active reset claim is busy, not a failure');

        foreach ([null, '', false] as $unreadable) {
            $this->db->fail_generation = true;
            if (null !== $unreadable) {
                $this->db->fail_generation = false;
                $this->db->rows['oidc_reset_generation'] = $unreadable;
            }
            $failed = false;
            $this->assertNull(OIDC_Reset_Guard::generation($failed));
            $this->assertTrue($failed, 'Unreadable generation flags failure');
        }
        $this->db->fail_generation = false;

        $GLOBALS['wpdb'] = new stdClass();
        $failed = false;
        $this->assertNull(OIDC_Reset_Guard::generation($failed));
        $this->assertTrue($failed, 'Incompatible wpdb flags failure');

        $GLOBALS['wpdb'] = null;
        $this->assertNull(OIDC_Reset_Guard::generation($failed));
        $this->assertTrue($failed, 'Missing wpdb flags failure');
    }

    public function test_begin_write_failed_flag_covers_insert_and_post_insert_read_only(): void
    {
        $failed = false;
        $this->db->fail_insert = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write(null, $failed));
        $this->assertTrue($failed, 'Failed INSERT flags failure');

        $this->db->fail_insert = false;
        $this->db->zero_insert = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write(null, $failed));
        $this->assertTrue($failed, 'Non-1 INSERT flags failure');
        $this->db->zero_insert = false;

        // Post-insert generation read failure: cleans up and flags failure.
        $this->db->fail_generation = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write(null, $failed));
        $this->assertTrue($failed);
        $this->assertSame([], $this->db->writerRows());
        $this->db->fail_generation = false;

        // Post-insert active claim and generation mismatch: clean up without failure.
        $this->db->before_generation_read = static function (ResetGuardFakeWpdb $db): void {
            $db->rows['oidc_reset_generation'] = 'reset:' . (time() + 600) . ':other:nonce';
        };
        $failed = true;
        $this->assertNull(OIDC_Reset_Guard::begin_write('0', $failed));
        $this->assertFalse($failed, 'Active claim after insert is busy, not failure');
        $this->assertSame([], $this->db->writerRows());

        $this->db->rows['oidc_reset_generation'] = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $this->assertNull(OIDC_Reset_Guard::begin_write('0', $failed));
        $this->assertFalse($failed, 'Generation mismatch is not failure');
        $this->assertSame([], $this->db->writerRows());

        // Missing or incompatible database flags failure before insert.
        $GLOBALS['wpdb'] = new stdClass();
        $this->assertNull(OIDC_Reset_Guard::begin_write(null, $failed));
        $this->assertTrue($failed);
        $GLOBALS['wpdb'] = null;
        $this->assertNull(OIDC_Reset_Guard::begin_write(null, $failed));
        $this->assertTrue($failed);
        $GLOBALS['wpdb'] = $this->db;

        // Successful registration clears a pre-set failure flag.
        $owner = OIDC_Reset_Guard::begin_write('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', $failed);
        $this->assertIsString($owner);
        $this->assertFalse($failed);
        OIDC_Reset_Guard::end_write($owner);
    }

    public function test_renew_write_failed_flag_distinguishes_query_error_from_zero_rows(): void
    {
        $owner = OIDC_Reset_Guard::begin_write('0');
        $this->assertIsString($owner);
        $key = 'oidc_reset_writer_' . $owner;

        $failed = true;
        $this->assertTrue(OIDC_Reset_Guard::renew_write($owner, $failed));
        $this->assertFalse($failed, 'Successful renewal clears failure flag');

        $this->db->fail_update = true;
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner, $failed));
        $this->assertTrue($failed, 'Failed renewal query flags failure');
        $this->db->fail_update = false;

        $this->db->rows[$key] = (string) time();
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner, $failed));
        $this->assertFalse($failed, 'Expired writer matching zero rows is normal, not DB failure');

        $GLOBALS['wpdb'] = new stdClass();
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner, $failed));
        $this->assertTrue($failed);
        $GLOBALS['wpdb'] = null;
        $this->assertFalse(OIDC_Reset_Guard::renew_write($owner, $failed));
        $this->assertTrue($failed);
    }
}
