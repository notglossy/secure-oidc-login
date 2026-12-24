<?php
/**
 * Tests for OIDC_Token_Refresh class.
 *
 * @package SecureOIDCLogin\Tests\Unit\Token
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Token;

use Brain\Monkey\Actions;
use Brain\Monkey\Functions;
use Mockery;
use OIDC_Client;
use OIDC_Token_Manager;
use OIDC_Token_Refresh;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;
use WP_Session_Tokens;

/**
 * Tests for the OIDC_Token_Refresh class.
 *
 * @covers OIDC_Token_Refresh
 */
class OIDCTokenRefreshTest extends OIDCTestCase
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
     * Token Refresh instance under test.
     *
     * @var OIDC_Token_Refresh
     */
    private OIDC_Token_Refresh $refresh;

    private mixed $previousDatabase;
    private bool $hadDatabase;

    /**
     * Set up test environment.
     */
    protected function setUp(): void
    {
        parent::setUp();

        // Stub wp_salt for encryption
        Functions\when('wp_salt')->justReturn('test-salt-value-for-unit-testing');
        Functions\when('wp_cache_delete')->justReturn(true);

        WP_Session_Tokens::reset();
        $this->hadDatabase = array_key_exists('wpdb', $GLOBALS);
        $this->previousDatabase = $GLOBALS['wpdb'] ?? null;
        // Model affected rows for a drop-in that does not extend wpdb.
        $GLOBALS['wpdb'] = new class {
            public string $options = 'site_options';
            public array $locks = [];
            public array $claims = [];
            public array $writers = [];
            public string $generation = '0';
            public bool $resetBusy = false;
            public array $queries = [];
            private array $args = [];

            public function prepare(string $sql, ...$args): string
            {
                $this->args = $args;
                return $sql;
            }

            public function get_var(string $sql)
            {
                $this->queries[] = $sql;
                if (str_contains($sql, 'oidc_reset_generation') || in_array('oidc_reset_generation', $this->args, true)) {
                    return $this->resetBusy ? null : $this->generation;
                }
                if (str_contains($sql, 'oidc_reset_writer_')) {
                    return (string) count($this->writers);
                }
                return '0';
            }

            public function query(string $sql): int
            {
                $this->queries[] = $sql;
                if (str_starts_with($sql, 'INSERT') && str_starts_with((string) ($this->args[0] ?? ''), 'oidc_reset_writer_')) {
                    [$key, $value] = $this->args;
                    if (isset($this->writers[$key])) {
                        return 0;
                    }
                    $this->writers[$key] = (string) $value;
                    return 1;
                }
                if (str_starts_with($sql, 'DELETE') && str_starts_with((string) ($this->args[0] ?? ''), 'oidc_reset_writer_')) {
                    $key = $this->args[0];
                    if (!isset($this->writers[$key])) {
                        return 0;
                    }
                    unset($this->writers[$key]);
                    return 1;
                }
                if (str_starts_with($sql, 'UPDATE') && str_starts_with((string) ($this->args[1] ?? ''), 'oidc_reset_writer_')) {
                    [$expiry, $key, $now] = $this->args;
                    if (($this->writers[$key] ?? 0) <= $now) {
                        return 0;
                    }
                    $this->writers[$key] = $expiry;
                    return 1;
                }
                if (str_starts_with($sql, 'INSERT IGNORE INTO site_options')) {
                    [$key, $value] = $this->args;
                    if (isset($this->locks[$key])) {
                        return 0;
                    }
                    $this->locks[$key] = (string) $value;
                    $this->claims[] = $key;
                    return 1;
                }
                if (str_starts_with($sql, 'UPDATE site_options') && str_contains($sql, 'OR option_value LIKE %s')) {
                    [$value, $key] = $this->args;
                    if (!isset($this->locks[$key])) {
                        return 0;
                    }
                    $current = (string) $this->locks[$key];
                    $cutoff = (int) $this->args[5];
                    if (!str_ends_with($current, ':refresh') && !str_ends_with($current, ':failed') && !str_ends_with($current, ':revoked') && (int) $current > $cutoff) {
                        return 0;
                    }
                    $this->locks[$key] = (string) $value;
                    $this->claims[] = $key;
                    return 1;
                }
                if (str_starts_with($sql, 'UPDATE site_options') && str_contains($sql, 'SUBSTRING_INDEX(option_value')) {
                    [$value, $key, $cutoff] = $this->args;
                    if (!isset($this->locks[$key]) || (int) $this->locks[$key] > $cutoff) {
                        return 0;
                    }
                    $this->locks[$key] = (string) $value;
                    $this->claims[] = $key;
                    return 1;
                }
                if (str_starts_with($sql, 'UPDATE site_options SET option_value = %s WHERE option_name = %s AND option_value = %s')) {
                    [$value, $key, $expected] = $this->args;
                    if (!isset($this->locks[$key]) || (string) $this->locks[$key] !== (string) $expected) {
                        return 0;
                    }
                    $this->locks[$key] = $value;
                    return 1;
                }
                if (str_starts_with($sql, 'UPDATE site_options SET option_value = %s WHERE option_name = %s AND option_value LIKE %s')) {
                    [$value, $key, $pattern] = $this->args;
                    if (!isset($this->locks[$key]) || !str_ends_with((string) $this->locks[$key], ':failed')) {
                        return 0;
                    }
                    $this->locks[$key] = $value;
                    return 1;
                }
                if (str_starts_with($sql, 'DELETE FROM site_options WHERE option_name = %s AND option_value = %s')) {
                    [$key, $owner] = $this->args;
                    if (!isset($this->locks[$key]) || (string) $this->locks[$key] !== (string) $owner) {
                        return 0;
                    }
                    unset($this->locks[$key]);
                    return 1;
                }
                if (str_starts_with($sql, 'DELETE FROM site_options WHERE option_name LIKE %s')) {
                    [$like, $cutoff] = $this->args;
                    if ('oidc\\_reset\\_writer\\_%' === $like) {
                        $deleted = 0;
                        foreach ($this->locks as $lockKey => $value) {
                            if (str_starts_with($lockKey, 'oidc_reset_writer_') && (int) $value <= $cutoff) {
                                unset($this->locks[$lockKey]);
                                ++$deleted;
                            }
                        }
                        return $deleted;
                    }
                    $deleted = 0;
                    foreach ($this->locks as $lockKey => $value) {
                        if (str_starts_with($lockKey, 'oidc_refresh_lock_') && (int) $value <= $cutoff) {
                            unset($this->locks[$lockKey]);
                            ++$deleted;
                        }
                    }
                    return $deleted;
                }
                throw new \UnexpectedValueException($sql);
            }
        };

        $this->client = Mockery::mock(OIDC_Client::class);
        $this->token_manager = Mockery::mock(OIDC_Token_Manager::class);
        $this->token_manager->shouldReceive('get_expiration_time')->andReturn(time())->byDefault();

        $this->refresh = new OIDC_Token_Refresh($this->client, $this->token_manager);
    }

    protected function tearDown(): void
    {
        WP_Session_Tokens::reset();
        if ($this->hadDatabase) {
            $GLOBALS['wpdb'] = $this->previousDatabase;
        } else {
            unset($GLOBALS['wpdb']);
        }
        putenv('SECURE_OIDC_ENABLE_AUTO_TOKEN_REFRESH');
        putenv('SECURE_OIDC_ENFORCE_REFRESH_TOKEN_ROTATION');

        parent::tearDown();
    }

    /**
     * @dataProvider booleanEnvironmentOverrideProvider
     */
    public function testBooleanEnvironmentOverrides(
        string $optionKey,
        string $method,
        ?string $environment,
        array $options,
        bool $expected
    ): void {
        $environmentKey = 'SECURE_OIDC_' . strtoupper($optionKey);
        if (null === $environment) {
            putenv($environmentKey);
        } else {
            putenv($environmentKey . '=' . $environment);
        }

        Functions\when('get_option')->justReturn($options);

        $this->assertSame($expected, $this->refresh->{$method}());
    }

    /**
     * @return array<string, array{0: string, 1: string, 2: ?string, 3: array<string, mixed>, 4: bool}>
     */
    public static function booleanEnvironmentOverrideProvider(): array
    {
        $cases = [];
        foreach ([
            'enable_auto_token_refresh' => 'is_auto_refresh_enabled',
            'enforce_refresh_token_rotation' => 'is_rotation_enforced',
        ] as $optionKey => $method) {
            $cases[$optionKey . ': true environment overrides false option'] = [
                $optionKey,
                $method,
                'true',
                [$optionKey => false],
                true,
            ];
            $cases[$optionKey . ': false environment overrides true option'] = [
                $optionKey,
                $method,
                'false',
                [$optionKey => true],
                false,
            ];
            $cases[$optionKey . ': unset environment uses true option'] = [
                $optionKey,
                $method,
                null,
                [$optionKey => true],
                true,
            ];
            $cases[$optionKey . ': unset environment defaults to false'] = [
                $optionKey,
                $method,
                null,
                [],
                false,
            ];
            $cases[$optionKey . ': invalid environment uses true option'] = [
                $optionKey,
                $method,
                'invalid',
                [$optionKey => true],
                true,
            ];
            $cases[$optionKey . ': invalid environment uses false option'] = [
                $optionKey,
                $method,
                'invalid',
                [$optionKey => false],
                false,
            ];
        }

        return $cases;
    }

    /**
     * Test maybe_refresh skips when auto-refresh is disabled.
     */
    public function testMaybeRefreshSkipsWhenDisabled(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => false,
        ]);

        $result = $this->refresh->maybe_refresh(123);

        $this->assertTrue($result);
    }

    /**
     * Test maybe_refresh skips when no refresh token exists.
     */
    public function testMaybeRefreshSkipsWhenNoRefreshToken(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with(123)
            ->once()
            ->andReturn(false);

        $result = $this->refresh->maybe_refresh(123);

        $this->assertTrue($result);
    }

    /**
     * Test maybe_refresh skips when token is not expired.
     */
    public function testMaybeRefreshSkipsWhenNotExpired(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with(123)
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 300)
            ->once()
            ->andReturn(false);

        $result = $this->refresh->maybe_refresh(123);

        $this->assertTrue($result);
    }

    /**
     * Test maybe_refresh triggers when token is expiring.
     */
    public function testMaybeRefreshTriggersWhenExpiring(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with($user_id)
            ->twice()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 300)
            ->twice()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->maybe_refresh($user_id);

        $this->assertTrue($result);
    }

    /**
     * Test refresh success.
     */
    public function testRefreshSuccess(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        $this->assertTrue($result);
    }

    /**
     * Test refresh with rotation.
     */
    public function testRefreshWithRotation(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'rotated-refresh-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => true,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'rotated-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        $this->assertTrue($result);
    }

    /**
     * Test refresh fails without rotation when enforced.
     */
    public function testRefreshFailsWithoutRotationWhenEnforced(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        // No refresh_token in response = IdP didn't rotate
        $new_tokens = [
            'access_token' => 'new-access-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => true,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('clear_tokens')
            ->with($user_id)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_sessions_revoked', $result->get_error_code());
        $this->assertSame([$user_id], WP_Session_Tokens::$destroyed_user_ids);
    }

    /**
     * Test refresh warns without rotation when not enforced.
     */
    public function testRefreshWarnsWithoutRotationWhenNotEnforced(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        // No refresh_token in response = IdP didn't rotate
        $new_tokens = [
            'access_token' => 'new-access-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        // Should succeed even without rotation
        $this->assertTrue($result);
    }

    /**
     * Test refresh fails when client returns error.
     */
    public function testRefreshFailsWhenClientReturnsError(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        $error = new WP_Error('oidc_error', 'Token refresh failed');

        Functions\when('get_option')->justReturn([]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($error);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test refresh fails when no access_token in response.
     */
    public function testRefreshFailsWithMissingAccessToken(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        $new_tokens = [
            'refresh_token' => 'new-refresh-token',
            // Missing access_token
        ];

        Functions\when('get_option')->justReturn([]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_refresh_invalid_response', $result->get_error_code());
    }

    /**
     * Test is_auto_refresh_enabled returns true when enabled.
     */
    public function testIsAutoRefreshEnabledReturnsTrue(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
        ]);

        $this->assertTrue($this->refresh->is_auto_refresh_enabled());
    }

    /**
     * Test is_auto_refresh_enabled returns false when disabled.
     */
    public function testIsAutoRefreshEnabledReturnsFalse(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => false,
        ]);

        $this->assertFalse($this->refresh->is_auto_refresh_enabled());
    }

    /**
     * Test get_refresh_buffer returns configured value.
     */
    public function testGetRefreshBufferReturnsConfiguredValue(): void
    {
        Functions\when('get_option')->justReturn([
            'token_refresh_buffer' => 600,
        ]);

        $this->assertSame(600, $this->refresh->get_refresh_buffer());
    }

    /**
     * Test get_refresh_buffer returns default when not set.
     */
    public function testGetRefreshBufferReturnsDefaultWhenNotSet(): void
    {
        Functions\when('get_option')->justReturn([]);

        $this->assertSame(300, $this->refresh->get_refresh_buffer());
    }

    /**
     * Test get_refresh_buffer clamps to minimum.
     */
    public function testGetRefreshBufferClampsToMinimum(): void
    {
        Functions\when('get_option')->justReturn([
            'token_refresh_buffer' => 10, // Below minimum of 60
        ]);

        $this->assertSame(60, $this->refresh->get_refresh_buffer());
    }

    /**
     * Test get_refresh_buffer clamps to maximum.
     */
    public function testGetRefreshBufferClampsToMaximum(): void
    {
        Functions\when('get_option')->justReturn([
            'token_refresh_buffer' => 7200, // Above maximum of 3600
        ]);

        $this->assertSame(3600, $this->refresh->get_refresh_buffer());
    }

    /**
     * Test is_rotation_enforced returns true when enabled.
     */
    public function testIsRotationEnforcedReturnsTrue(): void
    {
        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => true,
        ]);

        $this->assertTrue($this->refresh->is_rotation_enforced());
    }

    /**
     * Test is_rotation_enforced returns false when disabled.
     */
    public function testIsRotationEnforcedReturnsFalse(): void
    {
        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->assertFalse($this->refresh->is_rotation_enforced());
    }

    /**
     * Test constants are defined correctly.
     */
    public function testConstantsAreDefined(): void
    {
        $this->assertSame(300, OIDC_Token_Refresh::DEFAULT_REFRESH_BUFFER);
        $this->assertSame(60, OIDC_Token_Refresh::MIN_REFRESH_BUFFER);
        $this->assertSame(3600, OIDC_Token_Refresh::MAX_REFRESH_BUFFER);
    }

    /**
     * Test refresh fails when get_refresh_token returns error.
     */
    public function testRefreshFailsWhenGetRefreshTokenFails(): void
    {
        $user_id = 123;
        $error = new WP_Error('oidc_token_not_found', 'Refresh token not found');

        Functions\when('get_option')->justReturn([]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($error);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_token_not_found', $result->get_error_code());
    }

    /**
     * Test refresh fails when store_tokens returns error.
     */
    public function testRefreshFailsWhenStoreTokensFails(): void
    {
        $user_id = 123;
        $old_refresh_token = 'old-refresh-token';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];
        $store_error = new WP_Error('oidc_encryption_failed', 'Failed to encrypt');

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($old_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($old_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn($store_error);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test same refresh token returned fails when rotation enforced.
     */
    public function testSameRefreshTokenFailsWhenRotationEnforced(): void
    {
        $user_id = 123;
        $same_refresh_token = 'same-refresh-token';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => $same_refresh_token, // Same as old
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => true,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($same_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($same_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        // Hash comparison shows it's the same token
        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, $same_refresh_token)
            ->once()
            ->andReturn(false);

        $this->token_manager
            ->shouldReceive('clear_tokens')
            ->with($user_id)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_sessions_revoked', $result->get_error_code());
        $this->assertSame([$user_id], WP_Session_Tokens::$destroyed_user_ids);
    }

    /**
     * Test same refresh token returned succeeds when rotation not enforced.
     *
     * When rotation enforcement is disabled, the same refresh token being returned
     * should still succeed (with a security warning logged).
     */
    public function testSameRefreshTokenSucceedsWhenRotationNotEnforced(): void
    {
        $user_id = 123;
        $same_refresh_token = 'same-refresh-token';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => $same_refresh_token, // Same as old
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn($same_refresh_token);

        $this->client
            ->shouldReceive('refresh_token')
            ->with($same_refresh_token)
            ->once()
            ->andReturn($new_tokens);

        // Hash comparison shows it's the same token (not rotated)
        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, $same_refresh_token)
            ->once()
            ->andReturn(false);

        // Should still store tokens even without rotation
        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        // Should succeed (with warning logged internally)
        $this->assertTrue($result);
    }

    /**
     * Test multiple consecutive refresh calls succeed with rotation.
     *
     * Simulates a chain of token refreshes where each refresh gets a new
     * rotated refresh token.
     */
    public function testMultipleConsecutiveRefreshesWithRotation(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
            'enforce_refresh_token_rotation' => true,
        ]);

        // First refresh cycle (pre-check + under-lock recheck per refresh)
        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with($user_id)
            ->times(4)
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 300)
            ->times(4)
            ->andReturn(true);

        // First refresh
        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('refresh-token-v1');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('refresh-token-v1')
            ->once()
            ->andReturn([
                'access_token' => 'access-token-v2',
                'refresh_token' => 'refresh-token-v2',
                'expires_in' => 3600,
            ]);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'refresh-token-v2')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->once()
            ->andReturn(true);

        $result1 = $this->refresh->maybe_refresh($user_id);
        $this->assertTrue($result1);

        // Second refresh cycle - need a new instance to clear options cache
        $this->refresh = new OIDC_Token_Refresh($this->client, $this->token_manager);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('refresh-token-v2');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('refresh-token-v2')
            ->once()
            ->andReturn([
                'access_token' => 'access-token-v3',
                'refresh_token' => 'refresh-token-v3',
                'expires_in' => 3600,
            ]);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'refresh-token-v3')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->once()
            ->andReturn(true);

        $result2 = $this->refresh->maybe_refresh($user_id);
        $this->assertTrue($result2);
    }

    /**
     * Test refresh after previous refresh failure recovers correctly.
     */
    public function testRefreshAfterPreviousFailureRecovers(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // First attempt fails
        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->twice()
            ->andReturn('refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('refresh-token')
            ->once()
            ->andReturn(new WP_Error('oidc_error', 'IdP temporarily unavailable'));

        $result1 = $this->refresh->refresh($user_id);
        $this->assertInstanceOf(WP_Error::class, $result1);

        // The next request after the failure lock's TTL can retry.
        $GLOBALS['wpdb']->locks['oidc_refresh_lock_123'] = ( time() - OIDC_Token_Refresh::REFRESH_LOCK_TTL - 1 ) . ':failed';
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        $this->client
            ->shouldReceive('refresh_token')
            ->with('refresh-token')
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result2 = $this->refresh->refresh($user_id);
        $this->assertTrue($result2);
    }

    /**
     * Test refresh for multiple different users.
     */
    public function testRefreshForMultipleUsers(): void
    {
        $user1_id = 100;
        $user2_id = 200;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // User 1 refresh
        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user1_id)
            ->once()
            ->andReturn('user1-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('user1-refresh-token')
            ->once()
            ->andReturn([
                'access_token' => 'user1-new-access',
                'refresh_token' => 'user1-new-refresh',
                'expires_in' => 3600,
            ]);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user1_id, 'user1-new-refresh')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->once()
            ->andReturn(true);

        $result1 = $this->refresh->refresh($user1_id);
        $this->assertTrue($result1);

        // User 2 refresh
        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user2_id)
            ->once()
            ->andReturn('user2-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('user2-refresh-token')
            ->once()
            ->andReturn([
                'access_token' => 'user2-new-access',
                'refresh_token' => 'user2-new-refresh',
                'expires_in' => 3600,
            ]);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user2_id, 'user2-new-refresh')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->once()
            ->andReturn(true);

        $result2 = $this->refresh->refresh($user2_id);
        $this->assertTrue($result2);
    }

    /**
     * Test refresh with empty access token in response.
     */
    public function testRefreshFailsWithEmptyAccessToken(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('refresh-token');

        // Empty string access_token is still invalid
        $this->client
            ->shouldReceive('refresh_token')
            ->with('refresh-token')
            ->once()
            ->andReturn([
                'access_token' => '',
                'refresh_token' => 'new-refresh-token',
                'expires_in' => 3600,
            ]);

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_refresh_invalid_response', $result->get_error_code());
    }

    /**
     * Test refresh with zero expires_in.
     */
    public function testRefreshWithZeroExpiresIn(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 0,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('refresh-token')
            ->once()
            ->andReturn($tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $tokens)
            ->once()
            ->andReturn(true);

        // Should succeed - expires_in validation is token manager's responsibility
        $result = $this->refresh->refresh($user_id);
        $this->assertTrue($result);
    }

    /**
     * Test refresh with only access_token in response (no refresh token, not enforced).
     */
    public function testRefreshWithOnlyAccessTokenWhenNotEnforced(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // Response has only access_token - no refresh token returned
        $tokens = [
            'access_token' => 'new-access-token',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // No rotation check since no refresh_token in response
        // Store should still be called with the tokens
        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);
        $this->assertTrue($result);
    }

    /**
     * Test maybe_refresh uses default buffer when not configured.
     */
    public function testMaybeRefreshUsesDefaultBuffer(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            // No token_refresh_buffer set - should use default 300
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn(true);

        // Should use default 300 second buffer
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 300)
            ->once()
            ->andReturn(false);

        $result = $this->refresh->maybe_refresh($user_id);
        $this->assertTrue($result);
    }

    /**
     * Test refresh with id_token in response.
     */
    public function testRefreshWithIdToken(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        Functions\when('get_user_meta')->justReturn('test-subject-123');

        // Response includes id_token (some IdPs return this on refresh)
        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'id_token' => 'new-id-token.jwt.here',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // id_token must be validated during refresh (OIDC Core Section 12.2)
        $this->client
            ->shouldReceive('validate_id_token')
            ->with('new-id-token.jwt.here', null, null, 'new-access-token')
            ->once()
            ->andReturn(['sub' => 'test-subject-123', 'iss' => 'https://idp.example.com']);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        // Should store all tokens including id_token
        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);
        $this->assertTrue($result);
    }

    /**
     * Test refresh buffer at exact minimum boundary.
     */
    public function testRefreshBufferAtMinimumBoundary(): void
    {
        Functions\when('get_option')->justReturn([
            'token_refresh_buffer' => 60, // Exactly at minimum
        ]);

        $this->assertSame(60, $this->refresh->get_refresh_buffer());
    }

    /**
     * Test refresh buffer at exact maximum boundary.
     */
    public function testRefreshBufferAtMaximumBoundary(): void
    {
        Functions\when('get_option')->justReturn([
            'token_refresh_buffer' => 3600, // Exactly at maximum
        ]);

        $this->assertSame(3600, $this->refresh->get_refresh_buffer());
    }

    /**
     * Test options are cached after first call.
     */
    public function testOptionsCaching(): void
    {
        // get_option should only be called once due to caching
        $call_count = 0;
        Functions\when('get_option')->alias(function () use (&$call_count) {
            $call_count++;
            return ['enable_auto_token_refresh' => false];
        });

        // Call multiple methods that use options
        $this->refresh->is_auto_refresh_enabled();
        $this->refresh->is_rotation_enforced();
        $this->refresh->get_refresh_buffer();

        // Options should be cached after first call
        $this->assertSame(1, $call_count);
    }

    /**
     * Test refresh fails when id_token validation fails (e.g. bad signature).
     */
    public function testRefreshFailsWhenIdTokenValidationFails(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'id_token' => 'invalid-id-token.jwt.here',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // validate_id_token returns error (bad signature)
        $this->client
            ->shouldReceive('validate_id_token')
            ->with('invalid-id-token.jwt.here', null, null, 'new-access-token')
            ->once()
            ->andReturn(new WP_Error('oidc_error', 'Invalid JWT signature'));

        // store_tokens should NOT be called
        $this->token_manager
            ->shouldNotReceive('store_tokens');

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_refresh_id_token_invalid', $result->get_error_code());
    }

    /**
     * Test refresh fails when id_token sub claim mismatches stored subject.
     */
    public function testRefreshFailsWhenIdTokenSubMismatch(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // Stored subject is different from the one in the refreshed id_token
        Functions\when('get_user_meta')->justReturn('original-subject-123');

        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'id_token' => 'new-id-token.jwt.here',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // validate_id_token succeeds but returns a different sub
        $this->client
            ->shouldReceive('validate_id_token')
            ->with('new-id-token.jwt.here', null, null, 'new-access-token')
            ->once()
            ->andReturn(['sub' => 'different-subject-456', 'iss' => 'https://idp.example.com']);

        // store_tokens should NOT be called
        $this->token_manager
            ->shouldNotReceive('store_tokens');

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_refresh_subject_mismatch', $result->get_error_code());
    }

    /**
     * Test refresh fails when no stored subject exists for verification.
     */
    public function testRefreshFailsWhenNoStoredSubjectWithIdToken(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // No stored oidc_subject in user meta
        Functions\when('get_user_meta')->justReturn('');

        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'id_token' => 'new-id-token.jwt.here',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // validate_id_token succeeds
        $this->client
            ->shouldReceive('validate_id_token')
            ->with('new-id-token.jwt.here', null, null, 'new-access-token')
            ->once()
            ->andReturn(['sub' => 'test-subject-123', 'iss' => 'https://idp.example.com']);

        // store_tokens should NOT be called
        $this->token_manager
            ->shouldNotReceive('store_tokens');

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_refresh_subject_missing', $result->get_error_code());
    }

    /**
     * Test refresh succeeds without id_token in response (validation skipped).
     */
    public function testRefreshSucceedsWithoutIdTokenInResponse(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // No id_token in response
        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // validate_id_token should NOT be called when no id_token present
        $this->client
            ->shouldNotReceive('validate_id_token');

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);
        $this->assertTrue($result);
    }

    /**
     * Test refresh skips id_token validation when id_token is empty string.
     */
    public function testRefreshSkipsValidationForEmptyIdToken(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        // Empty string id_token should be treated as absent
        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'id_token' => '',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // validate_id_token should NOT be called for empty id_token
        $this->client
            ->shouldNotReceive('validate_id_token');

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);
        $this->assertTrue($result);
    }

    /**
     * Test refresh fails when at_hash validation fails in id_token.
     */
    public function testRefreshFailsWhenAtHashValidationFails(): void
    {
        $user_id = 123;

        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'id_token' => 'id-token-with-bad-at-hash.jwt.here',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($tokens);

        // validate_id_token returns at_hash error
        $this->client
            ->shouldReceive('validate_id_token')
            ->with('id-token-with-bad-at-hash.jwt.here', null, null, 'new-access-token')
            ->once()
            ->andReturn(new WP_Error('oidc_error', 'at_hash claim validation failed'));

        // store_tokens should NOT be called
        $this->token_manager
            ->shouldNotReceive('store_tokens');

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_refresh_id_token_invalid', $result->get_error_code());
    }

    // =========================================================================
    // Refresh Concurrency Lock Tests
    // =========================================================================

    /**
     * Test refresh is skipped when another request holds the per-user lock.
     *
     * Prevents parallel requests from racing the refresh: with rotation-enforcing
     * IdPs, replaying the old refresh token after rotation can revoke the whole
     * token family and log the user out.
     */
    public function testRefreshSkipsWhenLockHeld(): void
    {
        $user_id = 123;

        $GLOBALS['wpdb']->locks['oidc_refresh_lock_123'] = time();
        WP_Session_Tokens::$sessions = [$user_id => [['login' => 10]], 456 => [['login' => 20]]];

        // Even with grace long expired, a live owner's contenders must not revoke.
        $this->token_manager->shouldReceive('get_expiration_time')->with($user_id)->andReturn(time() - 7200);
        $this->token_manager->shouldNotReceive('get_refresh_token');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->client->shouldNotReceive('refresh_token');

        $result = $this->refresh->refresh($user_id);

        // Treated as success: the concurrent request is handling the refresh
        $this->assertTrue($result);
        $this->assertCount(1, WP_Session_Tokens::get_instance($user_id)->get_all());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame(['oidc_refresh_lock_123'], array_keys($GLOBALS['wpdb']->locks));
    }

    /**
     * Test refresh takes over a lock whose TTL has expired (crashed request).
     */
    public function testRefreshTakesOverStaleLock(): void
    {
        $user_id = 123;
        $GLOBALS['wpdb']->locks['oidc_refresh_lock_123'] = time() - OIDC_Token_Refresh::REFRESH_LOCK_TTL - 10;

        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        $this->assertTrue($result);
        $this->assertSame(['oidc_refresh_lock_123'], $GLOBALS['wpdb']->claims);
        $this->assertSame([], $GLOBALS['wpdb']->locks);
    }

    /**
     * Test refresh acquires the lock and releases it on success.
     */
    public function testRefreshAcquiresAndReleasesLockOnSuccess(): void
    {
        $user_id = 123;
        Functions\when('get_option')->justReturn([
            'enforce_refresh_token_rotation' => false,
        ]);

        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->refresh($user_id);

        $this->assertTrue($result);
        $this->assertSame(['oidc_refresh_lock_123'], $GLOBALS['wpdb']->claims);
        $this->assertSame([], $GLOBALS['wpdb']->locks);
    }

    public function testRefreshSkipsHttpAndRevocationWhenResetBlocksWriter(): void
    {
        $GLOBALS['wpdb']->resetBusy = true;
        $metadataInvalidated = false;
        Functions\when('wp_cache_delete')->alias(
            static function ($key, $group) use (&$metadataInvalidated): bool {
                if ('user_meta' === $group) {
                    $metadataInvalidated = true;
                }
                return true;
            }
        );
        WP_Session_Tokens::$sessions = [123 => [['login' => 10]]];

        $this->token_manager->shouldNotReceive('get_refresh_token');
        $this->token_manager->shouldNotReceive('store_tokens');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->client->shouldNotReceive('refresh_token');

        $this->assertTrue($this->refresh->refresh(123));
        $this->assertFalse($metadataInvalidated);
        $this->assertSame([], $GLOBALS['wpdb']->locks);
        $this->assertSame([], $GLOBALS['wpdb']->writers);
        $this->assertCount(1, WP_Session_Tokens::get_instance(123)->get_all());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testRefreshRegistersWriterAndCleansItUpOnSuccess(): void
    {
        Functions\when('get_option')->justReturn(['enforce_refresh_token_rotation' => false]);
        $newTokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        $this->token_manager->shouldReceive('get_refresh_token')->with(123)->once()->andReturnUsing(
            static function () {
                \PHPUnit\Framework\Assert::assertCount(1, $GLOBALS['wpdb']->writers);
                return 'old-refresh-token';
            }
        );
        $this->client->shouldReceive('refresh_token')->with('old-refresh-token')->once()->andReturnUsing(
            static function () use ($newTokens) {
                \PHPUnit\Framework\Assert::assertCount(1, $GLOBALS['wpdb']->writers);
                return $newTokens;
            }
        );
        $this->token_manager->shouldReceive('was_refresh_token_rotated')->with(123, 'new-refresh-token')->once()->andReturn(true);
        $this->token_manager->shouldReceive('store_tokens')->with(123, $newTokens)->once()->andReturnUsing(
            static function () use ($newTokens) {
                \PHPUnit\Framework\Assert::assertCount(1, $GLOBALS['wpdb']->writers);
                return true;
            }
        );

        $this->assertTrue($this->refresh->refresh(123));
        $this->assertSame([], $GLOBALS['wpdb']->writers);
        $this->assertSame([], $GLOBALS['wpdb']->locks);
    }

    public function testRefreshCleansUpWriterThroughErrorRevocationOutcome(): void
    {
        Functions\when('get_option')->justReturn([]);
        WP_Session_Tokens::$sessions = [123 => [['login' => 10]]];

        $this->token_manager->shouldReceive('get_refresh_token')->with(123)->once()->andReturn('old-refresh-token');
        $this->client->shouldReceive('refresh_token')->with('old-refresh-token')->once()->andReturnUsing(
            static function () {
                \PHPUnit\Framework\Assert::assertCount(1, $GLOBALS['wpdb']->writers);
                return new WP_Error('invalid_grant', 'Grant revoked');
            }
        );
        $this->token_manager->shouldReceive('clear_tokens')->with(123)->once()->andReturn(true);

        $result = $this->refresh->refresh(123);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_sessions_revoked', $result->get_error_code());
        $this->assertSame([], $GLOBALS['wpdb']->writers);
        $this->assertSame([], WP_Session_Tokens::$sessions[123] ?? []);
    }

    /**
     * Test the lock is kept on failure so its TTL throttles retry storms.
     */
    public function testRefreshKeepsLockOnFailure(): void
    {
        $user_id = 123;
        Functions\when('get_option')->justReturn([]);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn(new WP_Error('oidc_error', 'IdP temporarily unavailable'));

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertArrayHasKey('oidc_refresh_lock_123', $GLOBALS['wpdb']->locks);
        $this->assertStringEndsWith(':failed', (string) $GLOBALS['wpdb']->locks['oidc_refresh_lock_123']);
        $this->assertTrue($this->refresh->refresh($user_id));
        $this->assertSame(['oidc_refresh_lock_123'], $GLOBALS['wpdb']->claims);
    }

    public function testExpiredLockOwnerCannotReleaseReplacement(): void
    {
        $replacement = time() + OIDC_Token_Refresh::REFRESH_LOCK_TTL;
        Functions\when('get_option')->justReturn([]);
        $this->token_manager->shouldReceive('get_refresh_token')->with(123)->once()->andReturn('old');
        $this->client->shouldReceive('refresh_token')->with('old')->once()->andReturn(['access_token' => 'new']);
        $this->token_manager->shouldReceive('store_tokens')->once()->andReturnUsing(
            static function () use ($replacement): bool {
                $GLOBALS['wpdb']->locks['oidc_refresh_lock_123'] = $replacement;
                return true;
            }
        );

        $this->assertTrue($this->refresh->refresh(123));
        $this->assertSame($replacement, $GLOBALS['wpdb']->locks['oidc_refresh_lock_123']);
    }

    public function testAbandonedLockCleanupIsBoundedAndScoped(): void
    {
        $GLOBALS['wpdb'] = $database = new \wpdb();
        $sweep = new \ReflectionMethod(OIDC_Token_Refresh::class, 'maybe_sweep_expired_locks');
        $sweep->invoke($this->refresh, true);

        $this->assertStringContainsString('DELETE FROM wp_options WHERE option_name LIKE %s', $database->queries[0]);
        $this->assertStringContainsString('CAST(SUBSTRING_INDEX(option_value, \':\', 1) AS UNSIGNED) <= %d LIMIT 100', $database->queries[0]);
        $this->assertSame('oidc\_refresh\_lock\_%', $database->last_args[0]);
        $this->assertLessThanOrEqual(time() - OIDC_Token_Refresh::REFRESH_LOCK_TTL, $database->last_args[1]);
    }

    public function testSweepSamplerSeamAndFailureAreDeterministicAndFailSoft(): void
    {
        $sweep = new \ReflectionMethod(OIDC_Token_Refresh::class, 'maybe_sweep_expired_locks');
        $GLOBALS['wpdb'] = $database = new \wpdb();

        $sweep->invoke($this->refresh, false, static fn (int $min, int $max): int => 2);
        $this->assertSame([], $database->queries);

        $sweep->invoke($this->refresh, false, static fn (int $min, int $max): int => 1);
        $this->assertCount(1, $database->queries);

        $sweep->invoke($this->refresh, false, static function (int $min, int $max): int {
            throw new \RuntimeException('CSPRNG unavailable');
        });
        $this->assertCount(1, $database->queries);
    }

    public function testSweepGuardSkipsIncompatibleDatabaseBeforeSampling(): void
    {
        $sweep = new \ReflectionMethod(OIDC_Token_Refresh::class, 'maybe_sweep_expired_locks');
        $sampled = false;
        $sampler = static function (int $min, int $max) use (&$sampled): int {
            $sampled = true;
            return 1;
        };

        $GLOBALS['wpdb'] = new \stdClass();
        $sweep->invoke($this->refresh, false, $sampler);

        // Has prepare/query/options but lacks esc_like(): must exit before sampling.
        $GLOBALS['wpdb'] = new class {
            public string $options = 'wp_options';
            public function prepare($sql, ...$args): string
            {
                throw new \RuntimeException('prepare must not run');
            }
            public function query($sql): int
            {
                throw new \RuntimeException('query must not run');
            }
        };
        $sweep->invoke($this->refresh, false, $sampler);
        $this->assertFalse($sampled);
    }

    public function testRetryCooldownClaimReloadsMetadataAndReleasesWhenFresh(): void
    {
        $GLOBALS['wpdb']->locks['oidc_refresh_lock_123'] = (time() - 5) . ':failed';
        WP_Session_Tokens::$sessions = [123 => [['login' => 10]]];

        $cache_cleared = false;
        Functions\when('wp_cache_delete')->alias(
            static function ($key, $group) use (&$cache_cleared): bool {
                \PHPUnit\Framework\Assert::assertSame(123, $key);
                \PHPUnit\Framework\Assert::assertSame('user_meta', $group);
                $cache_cleared = true;
                return true;
            }
        );

        $checks = 0;
        $this->token_manager->shouldReceive('get_expiration_time')->with(123)->twice()->andReturnUsing(
            static function () use (&$checks, &$cache_cleared): int {
                ++$checks;
                if (1 === $checks) {
                    return time() - 3600;
                }
                \PHPUnit\Framework\Assert::assertTrue($cache_cleared);
                return time() + 1200;
            }
        );
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->token_manager->shouldNotReceive('get_refresh_token');
        $this->client->shouldNotReceive('refresh_token');

        $this->assertTrue($this->refresh->refresh(123));
        $this->assertTrue($cache_cleared);
        $this->assertSame([], $GLOBALS['wpdb']->locks);
        $this->assertCount(1, WP_Session_Tokens::get_instance(123)->get_all());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testStaleOwnerFailureCannotOverwriteReplacementOrRevokeSessions(): void
    {
        $replacement = (string) (time() + 5);
        WP_Session_Tokens::$sessions = [123 => [['login' => 10], ['login' => 11]]];

        $this->token_manager->shouldReceive('get_refresh_token')->with(123)->once()->andReturn('old');
        $this->token_manager->shouldReceive('get_expiration_time')->with(123)->andReturn(time() - 7200);
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->client->shouldReceive('refresh_token')->with('old')->once()->andReturnUsing(
            static function () use ($replacement) {
                // Another owner took over our expired claim while we were in flight.
                $GLOBALS['wpdb']->locks['oidc_refresh_lock_123'] = $replacement;
                return new WP_Error('oidc_error', 'Late timeout');
            }
        );

        $result = $this->refresh->refresh(123);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame($replacement, $GLOBALS['wpdb']->locks['oidc_refresh_lock_123']);
        $this->assertCount(2, WP_Session_Tokens::get_instance(123)->get_all());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testMissingDatabaseCannotPermitAnUnserializedRefresh(): void
    {
        $GLOBALS['wpdb'] = null;
        $this->client->shouldNotReceive('refresh_token');
        $this->assertTrue($this->refresh->refresh(123));
    }

    public function testFailedDatabaseClaimDoesNotReplayCredentials(): void
    {
        $database = Mockery::mock(\wpdb::class);
        $GLOBALS['wpdb'] = $database;
        $database->shouldReceive('prepare')->once()->andReturn('prepared claim');
        $database->shouldReceive('query')->with('prepared claim')->once()->andReturn(false);
        $this->client->shouldNotReceive('refresh_token');
        $this->assertTrue($this->refresh->refresh(123));
    }

    /**
     * @dataProvider databaseLockClaimResultProvider
     */
    public function testDatabaseLockClaimResultsLogGenericErrorsOnly(array $queryResults, bool $expectsLog): void
    {
        $sentinel = 'SENTINEL_DB_ERROR_MUST_NOT_LEAK';
        $database = Mockery::mock(\wpdb::class);
        $database->options = 'wp_options';
        $database->last_error = $sentinel;
        $GLOBALS['wpdb'] = $database;

        $prepared = array_map(
            static fn (int $index): string => 'prepared claim ' . $index,
            array_keys($queryResults)
        );
        $database->shouldReceive('prepare')->times(count($queryResults))->andReturn(...$prepared);
        $database->shouldReceive('query')->times(count($queryResults))->andReturn(...$queryResults);
        $this->token_manager->shouldNotReceive('get_refresh_token');
        $this->client->shouldNotReceive('refresh_token');

        [$result, $log] = $this->captureErrorLog(fn () => $this->refresh->refresh(123));

        $this->assertTrue($result);
        $this->assertStringNotContainsString($sentinel, $log);
        if ($expectsLog) {
            $this->assertNotSame('', trim($log));
            $this->assertStringContainsStringIgnoringCase('lock', $log);
        } else {
            $this->assertSame('', $log);
        }
    }

    public static function databaseLockClaimResultProvider(): array
    {
        return [
            'false INSERT logs generic lock failure' => [[false], true],
            '0 INSERT then false takeover logs generic lock failure' => [[0, false], true],
            '0 INSERT then 0 takeover is quiet contention' => [[0, 0], false],
        ];
    }

    public function testFailedSessionLockClaimLogsGenericErrorWithoutDatabaseDetails(): void
    {
        $sentinel = 'SENTINEL_SESSION_LOCK_DB_ERROR';
        $database = Mockery::mock(\wpdb::class);
        $database->options = 'wp_options';
        $database->last_error = $sentinel;
        $GLOBALS['wpdb'] = $database;

        $database->shouldReceive('prepare')->once()->andReturn('prepared session lock claim');
        $database->shouldReceive('query')->with('prepared session lock claim')->once()->andReturn(false);

        [$owner, $log] = $this->captureErrorLog(fn () => $this->refresh->acquire_session_lock(123));

        $this->assertNull($owner);
        $this->assertNotSame('', trim($log));
        $this->assertStringContainsStringIgnoringCase('lock', $log);
        $this->assertStringNotContainsString($sentinel, $log);
    }

    /**
     * @dataProvider refreshFailureProvider
     */
    public function testRefreshFailureSessionPolicy(
        bool $deferred,
        string $code,
        string $message,
        ?int $age,
        bool $revoked
    ): void {
        Functions\when('get_option')->justReturn(['enable_auto_token_refresh' => true]);
        $sessions = [123 => [['login' => 10], ['login' => 20]], 456 => [['login' => 30]]];
        WP_Session_Tokens::$sessions = $sessions;
        $checks = $deferred ? 3 : 2;
        $this->token_manager->shouldReceive('has_refresh_token')->with(123)->times($checks)->andReturn(true);
        $this->token_manager->shouldReceive('is_token_expired')->with(123, 300)->times($checks)->andReturn(true);
        $this->token_manager->shouldReceive('is_token_expired')->with(123, 0)->once()->andReturn(!$deferred);
        $this->token_manager->shouldReceive('get_refresh_token')->with(123)->once()->andReturn('old');
        $this->token_manager->shouldReceive('get_expiration_time')->with(123)
            ->andReturn(null === $age ? null : time() - $age);
        $error = new WP_Error($code, $message);
        $this->client->shouldReceive('refresh_token')->with('old')->once()->andReturn($error);
        if ($revoked) {
            $this->token_manager->shouldReceive('clear_tokens')->with(123)->once()->andReturnUsing(
                function (): void {
                    $this->assertSame([], WP_Session_Tokens::get_instance(123)->get_all());
                }
            );
        } else {
            $this->token_manager->shouldNotReceive('clear_tokens');
        }

        if ($deferred) {
            Actions\expectAdded('shutdown')->once();
            $this->assertTrue($this->refresh->maybe_refresh_async(123));
            $this->assertSame($sessions, WP_Session_Tokens::$sessions);
            $this->refresh->run_deferred_refresh();
        } else {
            $result = $this->refresh->maybe_refresh_async(123);
            $this->assertInstanceOf(WP_Error::class, $result);
            if ($revoked) {
                $this->assertSame('oidc_sessions_revoked', $result->get_error_code());
            } else {
                $this->assertSame($error, $result);
            }
        }

        if ($revoked) {
            $this->assertSame([123], WP_Session_Tokens::$destroyed_user_ids);
            unset($sessions[123]);
        } else {
            $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        }
        $this->assertSame($sessions, WP_Session_Tokens::$sessions);
    }

    public static function refreshFailureProvider(): array
    {
        return [
            'immediate invalid grant' => [false, 'invalid_grant', 'Revoked', 10, true],
            'shutdown invalid grant' => [true, 'invalid_grant', 'Revoked', -120, true],
            'shutdown timeout' => [true, 'oidc_error', 'Timeout', -120, false],
            'timeout within grace' => [false, 'oidc_error', 'Timeout', 3500, false],
            'timeout at deadline' => [false, 'oidc_error', 'Timeout', 3600, true],
            '503 within grace' => [false, 'oidc_error', 'HTTP 503', 3500, false],
            '503 beyond deadline' => [false, 'oidc_error', 'HTTP 503', 3601, true],
            'unknown expiry cannot establish grace' => [false, 'oidc_error', 'Timeout', null, true],
        ];
    }

    /**
     * Enforced rotation failures are policy failures, not outages: they
     * revoke only the affected user's sessions and clear tokens immediately,
     * both inline and on the deferred shutdown path (with a fresh access token
     * inside the refresh buffer, so the outage grace period would apply to
     * temporary errors instead).
     *
     * @dataProvider rotationPolicyFailureProvider
     */
    public function testEnforcedRotationFailureRevokesSessionsImmediately(
        bool $deferred,
        bool $sameTokenReturned
    ): void {
        $user_id = 123;
        $old_token = 'old-refresh-token';
        $options = [
            'enable_auto_token_refresh' => true,
            'enforce_refresh_token_rotation' => true,
            'token_refresh_buffer' => 300,
        ];
        Functions\when('get_option')->justReturn($options);

        WP_Session_Tokens::$sessions = [
            123 => [['login' => 10], ['login' => 20]],
            456 => [['login' => 30]],
        ];
        $other_sessions = [456 => [['login' => 30]]];

        $new_tokens = ['access_token' => 'new-access-token', 'expires_in' => 3600];
        if ($sameTokenReturned) {
            $new_tokens['refresh_token'] = $old_token;
        }

        if ($deferred) {
            $this->token_manager->shouldReceive('has_refresh_token')->with($user_id)->times(3)->andReturn(true);
            $this->token_manager->shouldReceive('is_token_expired')->with($user_id, 300)->times(3)->andReturn(true);
            $this->token_manager->shouldReceive('is_token_expired')->with($user_id, 0)->once()->andReturn(false);
            Actions\expectAdded('shutdown')->once();
        } else {
            $this->token_manager->shouldReceive('has_refresh_token')->with($user_id)->twice()->andReturn(true);
            $this->token_manager->shouldReceive('is_token_expired')->with($user_id, 300)->twice()->andReturn(true);
            $this->token_manager->shouldReceive('is_token_expired')->with($user_id, 0)->once()->andReturn(true);
        }

        $this->token_manager->shouldReceive('get_refresh_token')->with($user_id)->once()->andReturn($old_token);
        $this->client->shouldReceive('refresh_token')->with($old_token)->once()->andReturn($new_tokens);
        if ($sameTokenReturned) {
            $this->token_manager->shouldReceive('was_refresh_token_rotated')
                ->with($user_id, $old_token)->once()->andReturn(false);
        }

        $this->token_manager->shouldReceive('clear_tokens')->with($user_id)->once()->andReturnUsing(
            function () use ($user_id): void {
                $this->assertSame([], WP_Session_Tokens::get_instance($user_id)->get_all());
            }
        );
        $this->token_manager->shouldNotReceive('store_tokens');

        if ($deferred) {
            $this->assertTrue($this->refresh->maybe_refresh_async($user_id));
            $this->assertCount(2, WP_Session_Tokens::get_instance(123)->get_all());
            $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);

            $this->refresh->run_deferred_refresh();
            $this->assertSame([$user_id], WP_Session_Tokens::$destroyed_user_ids);
        } else {
            $result = $this->refresh->maybe_refresh_async($user_id);
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_sessions_revoked', $result->get_error_code());
            $this->assertSame([$user_id], WP_Session_Tokens::$destroyed_user_ids);
        }

        $this->assertSame($other_sessions, WP_Session_Tokens::$sessions);
    }

    public static function rotationPolicyFailureProvider(): array
    {
        return [
            'immediate missing refresh token' => [false, false],
            'immediate unchanged refresh token' => [false, true],
            'shutdown missing refresh token' => [true, false],
            'shutdown unchanged refresh token' => [true, true],
        ];
    }

    public function testResetBlocksOverdueRevocationAndReleasesClaim(): void
    {
        $db = $GLOBALS['wpdb'];
        $db->resetBusy = true;
        $db->locks['oidc_refresh_lock_123'] = time() . ':failed';
        WP_Session_Tokens::$sessions[123] = [['login' => 10]];
        $this->token_manager->shouldReceive('get_expiration_time')->once()->andReturn(time() - 7200);
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->assertTrue($this->refresh->refresh(123));
        $this->assertSame([], $db->locks);
        $this->assertSame([], $db->writers);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testOverdueWorkerLosingWriterCannotRevokeNewLogin(): void
    {
        $db = $GLOBALS['wpdb'];
        $db->locks['oidc_refresh_lock_123'] = time() . ':failed';
        $this->token_manager->shouldReceive('get_expiration_time')->twice()->andReturnUsing(function () use ($db) {
            if ($db->writers) {
                $db->writers = [];
                WP_Session_Tokens::$sessions[123] = [['login' => 99]];
            }
            return time() - 7200;
        });
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->assertTrue($this->refresh->refresh(123));
        $this->assertSame([['login' => 99]], WP_Session_Tokens::get_instance(123)->get_all());
        $this->assertSame([], $db->locks);
    }

    public function testExpiredWriterCannotStoreLateRefresh(): void
    {
        $this->token_manager->shouldReceive('get_refresh_token')->once()->andReturn('old');
        $this->token_manager->shouldReceive('was_refresh_token_rotated')->once()->with(123, 'rotated')->andReturn(true);
        $this->client->shouldReceive('refresh_token')->once()->andReturnUsing(function () {
            $GLOBALS['wpdb']->writers = [];
            return ['access_token' => 'late', 'refresh_token' => 'rotated'];
        });
        $this->token_manager->shouldNotReceive('store_tokens');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->token_manager->shouldNotReceive('get_expiration_time');
        $this->assertSame('oidc_refresh_superseded', $this->refresh->refresh(123)->get_error_code());
        $this->assertSame([], $GLOBALS['wpdb']->locks);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testRetryLockDoesNotExtendExpiredGrace(): void
    {
        WP_Session_Tokens::$sessions = [123 => [['login' => 10], ['login' => 20]], 456 => [['login' => 30]]];
        $checks = 0;
        $this->token_manager->shouldReceive('get_expiration_time')->with(123)->andReturnUsing(
            static function () use (&$checks): int {
                ++$checks;
                return 1 === $checks ? time() - 3570 : time() - 3600;
            }
        );
        $this->token_manager->shouldReceive('get_refresh_token')->with(123)->once()->andReturn('old');
        $this->token_manager->shouldReceive('clear_tokens')->with(123)->once();
        $this->client->shouldReceive('refresh_token')->with('old')->once()
            ->andReturn(new WP_Error('oidc_error', 'Timeout'));

        $this->assertSame('oidc_error', $this->refresh->refresh(123)->get_error_code());
        $this->assertStringEndsWith(':failed', (string) $GLOBALS['wpdb']->locks['oidc_refresh_lock_123']);
        $this->assertCount(2, WP_Session_Tokens::get_instance(123)->get_all());
        $this->assertSame('oidc_sessions_revoked', $this->refresh->refresh(123)->get_error_code());
        $this->assertSame([456 => [['login' => 30]]], WP_Session_Tokens::$sessions);
        // Revocation finished: row becomes a ':revoked' tombstone (not an active
        // ':enforcing' writer), replaceable by a future login session claim.
        $this->assertStringEndsWith(':revoked', (string) $GLOBALS['wpdb']->locks['oidc_refresh_lock_123']);

        // A later contender sees the tombstone (not ':failed')
        // and must not repeat revocation or token clearing on the ended user.
        $this->assertTrue($this->refresh->refresh(123));
        $this->assertSame([123], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertSame([456 => [['login' => 30]]], WP_Session_Tokens::$sessions);
    }

    /**
     * Test maybe_refresh_async skips when auto-refresh is disabled.
     */
    public function testMaybeRefreshAsyncSkipsWhenDisabled(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => false,
        ]);

        $result = $this->refresh->maybe_refresh_async(123);

        $this->assertTrue($result);
    }

    /**
     * Test maybe_refresh_async defers the IdP round trip to shutdown when the
     * token is inside the refresh buffer but still valid.
     */
    public function testMaybeRefreshAsyncDefersWhenInsideBuffer(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with(123)
            ->once()
            ->andReturn(true);

        // Inside the buffer window, but not yet fully expired.
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 300)
            ->once()
            ->andReturn(true);
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 0)
            ->once()
            ->andReturn(false);

        // The refresh must be scheduled for shutdown, not run inline.
        Actions\expectAdded('shutdown')->once();
        $this->client->shouldNotReceive('refresh_token');

        $result = $this->refresh->maybe_refresh_async(123);

        $this->assertTrue($result);
    }

    /**
     * Test maybe_refresh_async refreshes synchronously when the token has
     * fully expired (the request cannot proceed on the stored token, and
     * failure enforcement must be able to log the user out).
     */
    public function testMaybeRefreshAsyncRefreshesInlineWhenFullyExpired(): void
    {
        $user_id = 123;
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with($user_id)
            ->twice()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 300)
            ->twice()
            ->andReturn(true);
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 0)
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $result = $this->refresh->maybe_refresh_async($user_id);

        $this->assertTrue($result);
    }

    /**
     * Test the same user is only scheduled once per request even when
     * maybe_refresh_async runs multiple times.
     */
    public function testMaybeRefreshAsyncSchedulesShutdownHookOnce(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with(123)
            ->twice()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 300)
            ->twice()
            ->andReturn(true);
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 0)
            ->twice()
            ->andReturn(false);

        Actions\expectAdded('shutdown')->once();

        $this->assertTrue($this->refresh->maybe_refresh_async(123));
        $this->assertTrue($this->refresh->maybe_refresh_async(123));
    }

    /**
     * Test run_deferred_refresh re-checks token state at shutdown and
     * no-ops when a concurrent request already refreshed, then clears the
     * slot so a second invocation does nothing.
     */
    public function testRunDeferredRefreshReChecksAndClearsSlot(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with(123)
            ->twice()
            ->andReturn(true);

        // Inside the buffer at schedule time; already refreshed by the time
        // shutdown runs (e.g. a concurrent request won the lock).
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 300)
            ->twice()
            ->andReturn(true, false);
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with(123, 0)
            ->once()
            ->andReturn(false);

        $this->client->shouldNotReceive('refresh_token');

        $this->assertTrue($this->refresh->maybe_refresh_async(123));

        $this->refresh->run_deferred_refresh();

        // The slot is cleared: a second run must not re-check anything (the
        // mock expectations above are exact counts).
        $this->refresh->run_deferred_refresh();
    }

    /**
     * Test run_deferred_refresh performs the actual refresh at shutdown
     * when the token is still inside the buffer.
     */
    public function testRunDeferredRefreshRefreshesAtShutdown(): void
    {
        $user_id = 123;
        $new_tokens = [
            'access_token' => 'new-access-token',
            'refresh_token' => 'new-refresh-token',
            'expires_in' => 3600,
        ];

        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
            'enforce_refresh_token_rotation' => false,
        ]);

        $this->token_manager
            ->shouldReceive('has_refresh_token')
            ->with($user_id)
            ->times(3)
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 300)
            ->times(3)
            ->andReturn(true);
        $this->token_manager
            ->shouldReceive('is_token_expired')
            ->with($user_id, 0)
            ->once()
            ->andReturn(false);

        $this->token_manager
            ->shouldReceive('get_refresh_token')
            ->with($user_id)
            ->once()
            ->andReturn('old-refresh-token');

        $this->client
            ->shouldReceive('refresh_token')
            ->with('old-refresh-token')
            ->once()
            ->andReturn($new_tokens);

        $this->token_manager
            ->shouldReceive('was_refresh_token_rotated')
            ->with($user_id, 'new-refresh-token')
            ->once()
            ->andReturn(true);

        $this->token_manager
            ->shouldReceive('store_tokens')
            ->with($user_id, $new_tokens)
            ->once()
            ->andReturn(true);

        $this->assertTrue($this->refresh->maybe_refresh_async($user_id));

        $this->refresh->run_deferred_refresh();
    }

    /**
     * Automatic refreshes must re-check token state after invalidating cached
     * user metadata: stale metadata before wp_cache_delete() must neither
     * replay a rotated refresh token nor revoke sessions for removed tokens.
     *
     * @dataProvider staleMetadataRecheckProvider
     */
    public function testAsyncRecheckAfterCacheInvalidation(bool $deferred, bool $removed): void
    {
        $user_id = 123;
        $cache_cleared = false;
        $cache_deletes = 0;
        WP_Session_Tokens::$sessions = [$user_id => [['login' => 10]]];

        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'token_refresh_buffer' => 300,
        ]);
        Functions\when('wp_cache_delete')->alias(
            function ($key, $group) use ($user_id, &$cache_cleared, &$cache_deletes): bool {
                \PHPUnit\Framework\Assert::assertSame($user_id, $key);
                \PHPUnit\Framework\Assert::assertSame('user_meta', $group);
                $cache_deletes++;
                $cache_cleared = true;
                return true;
            }
        );

        // Pre-checks run against stale cached metadata; the under-lock
        // recheck runs after wp_cache_delete() and observes fresh state.
        $this->token_manager->shouldReceive('has_refresh_token')
            ->with($user_id)
            ->times($deferred ? 3 : 2)
            ->andReturnUsing(function () use (&$cache_cleared, $removed): bool {
                return $removed ? ! $cache_cleared : true;
            });
        $expiry_checks = $deferred ? ( $removed ? 2 : 3 ) : ( $removed ? 1 : 2 );
        $this->token_manager->shouldReceive('is_token_expired')
            ->with($user_id, 300)
            ->times($expiry_checks)
            ->andReturnUsing(function () use (&$cache_cleared): bool {
                return ! $cache_cleared;
            });
        $this->token_manager->shouldReceive('is_token_expired')
            ->with($user_id, 0)
            ->once()
            ->andReturn(! $deferred);

        $this->token_manager->shouldNotReceive('get_refresh_token');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->client->shouldNotReceive('refresh_token');

        if ($deferred) {
            Actions\expectAdded('shutdown')->once();
        }

        $this->assertTrue($this->refresh->maybe_refresh_async($user_id));
        $this->assertSame(! $deferred, $cache_cleared);

        if ($deferred) {
            $this->refresh->run_deferred_refresh();
        }

        $this->assertTrue($cache_cleared);
        $this->assertSame(1, $cache_deletes);
        $this->assertSame([], $GLOBALS['wpdb']->locks);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertCount(1, WP_Session_Tokens::get_instance($user_id)->get_all());
    }

    public static function staleMetadataRecheckProvider(): array
    {
        return [
            'inline concurrent rotation' => [false, false],
            'inline concurrent token removal' => [false, true],
            'shutdown concurrent rotation' => [true, false],
            'shutdown concurrent token removal' => [true, true],
        ];
    }

    /**
     * A sign-in completing while an old invalid_grant is in flight must fence
     * the stale refresh out of session revocation and credential clearing.
     */
    public function testConcurrentSessionSignInFencesLateInvalidGrant(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;
        WP_Session_Tokens::$sessions = [$user_id => [['login' => 10]], 456 => [['login' => 20]]];

        $this->token_manager->shouldReceive('get_refresh_token')
            ->with($user_id)->once()->andReturn('old-refresh-token');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->token_manager->shouldNotReceive('store_tokens');
        $this->client->shouldReceive('refresh_token')
            ->with('old-refresh-token')->once()->andReturnUsing(
                function () use ($user_id): WP_Error {
                    $session_owner = $this->refresh->acquire_session_lock($user_id);
                    \PHPUnit\Framework\Assert::assertNotNull($session_owner);
                    WP_Session_Tokens::$sessions[$user_id][] = ['login' => 11];
                    $this->refresh->release_session_lock($user_id, $session_owner);

                    return new WP_Error('invalid_grant', 'Refresh token already rotated');
                }
            );

        $result = $this->refresh->refresh($user_id);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertNotSame('oidc_sessions_revoked', $result->get_error_code());
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertCount(2, WP_Session_Tokens::get_instance($user_id)->get_all());
        $this->assertCount(1, WP_Session_Tokens::get_instance(456)->get_all());
        $this->assertArrayNotHasKey($key, $GLOBALS['wpdb']->locks);
    }

    /**
     * A successful token response from a superseded refresh generation must
     * never overwrite tokens stored by a newer sign-in.
     */
    public function testConcurrentSessionSignInFencesLateSuccessfulResponse(): void
    {
        $user_id = 123;
        Functions\when('get_option')->justReturn(['enforce_refresh_token_rotation' => false]);
        WP_Session_Tokens::$sessions = [$user_id => [['login' => 10]]];

        $this->token_manager->shouldReceive('get_refresh_token')
            ->with($user_id)->once()->andReturn('old-refresh-token');
        $this->token_manager->shouldNotReceive('store_tokens');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->client->shouldReceive('refresh_token')
            ->with('old-refresh-token')->once()->andReturnUsing(
                function () use ($user_id): array {
                    $session_owner = $this->refresh->acquire_session_lock($user_id);
                    \PHPUnit\Framework\Assert::assertNotNull($session_owner);
                    WP_Session_Tokens::$sessions[$user_id][] = ['login' => 11];
                    $this->refresh->release_session_lock($user_id, $session_owner);

                    return ['access_token' => 'stale-access-token'];
                }
            );

        $this->refresh->refresh($user_id);

        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
        $this->assertCount(2, WP_Session_Tokens::get_instance($user_id)->get_all());
    }

    /**
     * An active HTTP refresh lease is not takeover-eligible merely because
     * the legacy 60-second TTL window has elapsed.
     */
    public function testActiveRefreshStillExcludesSecondRequestAfterSixtySeconds(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;
        Functions\when('get_option')->justReturn(['enforce_refresh_token_rotation' => false]);
        $second_result = null;
        $aged_value = null;

        $this->token_manager->shouldReceive('get_refresh_token')
            ->with($user_id)->once()->andReturn('old-refresh-token');
        $this->client->shouldReceive('refresh_token')
            ->with('old-refresh-token')->once()->andReturnUsing(
                function () use ($user_id, $key, &$second_result, &$aged_value): array {
                    $current = (string) $GLOBALS['wpdb']->locks[$key];
                    $colon = strpos($current, ':');
                    \PHPUnit\Framework\Assert::assertNotFalse($colon);
                    // Age the numeric timestamp prefix by 61s, preserving suffix.
                    $aged_value = ((int) substr($current, 0, $colon) - 61) . substr($current, $colon);
                    $GLOBALS['wpdb']->locks[$key] = $aged_value;

                    $second_result = $this->refresh->refresh($user_id);
                    \PHPUnit\Framework\Assert::assertSame(
                        $aged_value,
                        $GLOBALS['wpdb']->locks[$key] ?? null
                    );

                    return ['access_token' => 'new-access-token'];
                }
            );
        $this->token_manager->shouldReceive('store_tokens')->zeroOrMoreTimes()->andReturn(true);

        $this->refresh->refresh($user_id);

        $this->assertTrue($second_result);
        $this->assertStringEndsWith(':refresh', (string) $aged_value);
    }

    /**
     * An owner whose claim was lost while validating tokens must never store.
     */
    public function testOwnerLosingClaimDuringValidationNeverStores(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;
        Functions\when('get_option')->justReturn(['enforce_refresh_token_rotation' => false]);
        Functions\when('get_user_meta')->justReturn('subject-123');
        $replacement = null;

        $this->token_manager->shouldReceive('get_refresh_token')
            ->with($user_id)->once()->andReturn('old-refresh-token');
        $this->token_manager->shouldNotReceive('store_tokens');
        $this->token_manager->shouldNotReceive('clear_tokens');
        $this->client->shouldReceive('refresh_token')
            ->with('old-refresh-token')->once()->andReturn([
                'access_token' => 'new-access-token',
                'id_token' => 'new-id-token',
            ]);
        $this->client->shouldReceive('validate_id_token')
            ->once()->andReturnUsing(
                function () use ($user_id, $key, &$replacement): array {
                    // Age out our lease, then let a concurrent claimant take over.
                    $current = (string) $GLOBALS['wpdb']->locks[$key];
                    $colon = strpos($current, ':');
                    $GLOBALS['wpdb']->locks[$key] = (time() - 200) . substr($current, $colon);
                    $replacement = $this->refresh->acquire_session_lock($user_id);
                    \PHPUnit\Framework\Assert::assertNotNull($replacement);

                    return ['sub' => 'subject-123'];
                }
            );

        $this->refresh->refresh($user_id);

        $this->assertSame($replacement, $GLOBALS['wpdb']->locks[$key]);
        $this->refresh->release_session_lock($user_id, $replacement);
    }

    /**
     * Losing ownership while retrieving the refresh credential must abort
     * before any HTTP token exchange.
     */
    public function testLosingClaimWhileRetrievingRefreshTokenSkipsHttp(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;
        $replacement = (string) (time() + 80) . ':fedcba9876543210:refresh';

        $this->token_manager->shouldReceive('get_refresh_token')
            ->with($user_id)->once()->andReturnUsing(
                static function () use ($key, $replacement): string {
                    // Simulate another owner replacing our claim mid-read.
                    $GLOBALS['wpdb']->locks[$key] = $replacement;
                    return 'old-refresh-token';
                }
            );
        $this->client->shouldNotReceive('refresh_token');
        $this->token_manager->shouldNotReceive('store_tokens');
        $this->token_manager->shouldNotReceive('clear_tokens');

        $this->refresh->refresh($user_id);

        $this->assertSame($replacement, $GLOBALS['wpdb']->locks[$key]);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
    }

    /**
     * Session claims never supersede an active session writer or a refresh
     * already in its exclusive commit/enforcement phase.
     */
    public function testBusySessionWriterAndEnforcingRowCannotBeSuperseded(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;

        $first = $this->refresh->acquire_session_lock($user_id);
        $this->assertNotNull($first);
        $this->assertNull($this->refresh->acquire_session_lock($user_id));
        $this->refresh->release_session_lock($user_id, $first);

        $enforcing = (string) (time() + 80) . ':0123456789abcdef:enforcing';
        $GLOBALS['wpdb']->locks[$key] = $enforcing;
        $this->assertNull($this->refresh->acquire_session_lock($user_id));
        $this->assertSame($enforcing, $GLOBALS['wpdb']->locks[$key]);
    }

    /**
     * Claim tokens are unique even within one second, and releasing an old
     * or wrong owner token never removes a live replacement's claim.
     */
    public function testSameSecondReplacementAndReleaseSafety(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;

        $owner1 = $this->refresh->acquire_session_lock($user_id);
        $this->assertNotNull($owner1);

        $this->refresh->release_session_lock($user_id, 'not-the-current-owner');
        $this->assertArrayHasKey($key, $GLOBALS['wpdb']->locks);

        $this->refresh->release_session_lock($user_id, $owner1);
        $this->assertArrayNotHasKey($key, $GLOBALS['wpdb']->locks);

        $owner2 = $this->refresh->acquire_session_lock($user_id);
        $this->assertNotNull($owner2);
        $this->assertNotSame($owner1, $owner2);

        // Releasing the superseded owner again must leave $owner2's row intact.
        $this->refresh->release_session_lock($user_id, $owner1);
        $this->assertSame($owner2, $GLOBALS['wpdb']->locks[$key]);

        $this->refresh->release_session_lock($user_id, $owner2);
        $this->assertArrayNotHasKey($key, $GLOBALS['wpdb']->locks);
    }

    /**
     * A failed-refresh retry cooldown yields immediately to a session claim,
     * and the claim blocks concurrent refreshes until released.
     */
    public function testSessionClaimSupersedesFailedCooldown(): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;
        Functions\when('get_option')->justReturn([]);

        $this->token_manager->shouldReceive('get_refresh_token')
            ->with($user_id)->once()->andReturn('old-refresh-token');
        $this->client->shouldReceive('refresh_token')
            ->with('old-refresh-token')->once()->andReturn(new WP_Error('oidc_error', 'IdP temporarily unavailable'));
        $this->token_manager->shouldNotReceive('clear_tokens');

        $failed = $this->refresh->refresh($user_id);
        $this->assertInstanceOf(WP_Error::class, $failed);
        $this->assertStringEndsWith(':failed', (string) $GLOBALS['wpdb']->locks[$key]);

        $session_owner = $this->refresh->acquire_session_lock($user_id);
        $this->assertNotNull($session_owner);
        $this->assertStringNotContainsString(':failed', (string) $GLOBALS['wpdb']->locks[$key]);

        // Cooldown was superseded and the session writer is active: no new refresh.
        $this->assertTrue($this->refresh->refresh($user_id));
        $this->refresh->release_session_lock($user_id, $session_owner);
        $this->assertArrayNotHasKey($key, $GLOBALS['wpdb']->locks);
    }

    /**
     * A crashed owner's stale lease must be reclaimable by a session lock even
     * when abandoned in exclusive or non-standard suffix phases (no permanent
     * login lockout); fresh rows in those phases stay protected.
     *
     * @dataProvider staleSessionTakeoverProvider
     */
    public function testSessionLockRecoversStalePhaseAndLegacyRows(string $suffix): void
    {
        $user_id = 123;
        $key = 'oidc_refresh_lock_' . $user_id;
        $prefix = (string) (time() - OIDC_Token_Refresh::REFRESH_LOCK_TTL - 10);
        $GLOBALS['wpdb']->locks[$key] = $suffix === '' ? $prefix : $prefix . ':' . bin2hex(random_bytes(4)) . $suffix;

        $owner = $this->refresh->acquire_session_lock($user_id);
        $this->assertNotNull($owner);
        $this->assertStringEndsWith(':session', (string) $GLOBALS['wpdb']->locks[$key]);
        $this->refresh->release_session_lock($user_id, $owner);
        $this->assertArrayNotHasKey($key, $GLOBALS['wpdb']->locks);
    }

    public static function staleSessionTakeoverProvider(): array
    {
        return [
            'abandoned reading' => [':reading'],
            'abandoned session' => [':session'],
            'abandoned enforcing' => [':enforcing'],
            'legacy numeric' => [''],
        ];
    }

    public function testSessionLockStillProtectsFreshExclusiveAndLegacyRows(): void
    {
        $key = 'oidc_refresh_lock_123';
        foreach ([(string) time() . ':abc:enforcing', (string) time() . ':abc:reading', (string) (time() - 10)] as $fresh) {
            $GLOBALS['wpdb']->locks[$key] = $fresh;
            $this->assertNull($this->refresh->acquire_session_lock(123));
            $this->assertSame($fresh, $GLOBALS['wpdb']->locks[$key]);
        }
    }

    public function testMissingDatabaseSessionLockIsSafeNoOp(): void
    {
        $GLOBALS['wpdb'] = null;
        $this->assertNull($this->refresh->acquire_session_lock(123));
        $this->refresh->release_session_lock(123, 'any-owner');
        $this->assertTrue(true);
    }

    /**
     * @dataProvider sessionTakeoverDbResultProvider
     */
    public function testSessionTakeoverStrictFalseVsZeroLogging(array $results, bool $expectsLog): void
    {
        $database = Mockery::mock(\wpdb::class);
        $database->options = 'wp_options';
        $GLOBALS['wpdb'] = $database;
        $database->shouldReceive('prepare')->times(count($results))->andReturn('prepared');
        $database->shouldReceive('query')->times(count($results))->andReturn(...$results);

        [$owner, $log] = $this->captureErrorLog(fn () => $this->refresh->acquire_session_lock(123));

        $this->assertNull($owner);
        $this->assertSessionLockLog($log, $expectsLog);
    }

    public static function sessionTakeoverDbResultProvider(): array
    {
        return [
            'takeover false logs' => [[0, false], true],
            'takeover zero contention retries quietly' => [array_fill(0, 12, 0), false],
        ];
    }

    public function testTransitionRefreshLockStrictFalseVsZeroLogging(): void
    {
        $method = new \ReflectionMethod(OIDC_Token_Refresh::class, 'transition_refresh_lock');
        foreach ([[false, true], [0, false]] as [$result, $expectsLog]) {
            $database = Mockery::mock(\wpdb::class);
            $database->options = 'wp_options';
            $GLOBALS['wpdb'] = $database;
            $database->shouldReceive('prepare')->once()->andReturn('prepared cas');
            $database->shouldReceive('query')->once()->with('prepared cas')->andReturn($result);

            [$ok, $log] = $this->captureErrorLog(fn () => $method->invoke($this->refresh, 123, 'old', 'new'));
            $this->assertFalse($ok);
            $this->assertSessionLockLog($log, $expectsLog);
        }
    }

    /**
     * @dataProvider overdueClaimDbResultProvider
     */
    public function testOverdueDeadlineClaimStrictFalseVsZeroLogging(int|false $claimResult, bool $expectsLog): void
    {
        $database = Mockery::mock(\wpdb::class);
        $database->options = 'wp_options';
        $GLOBALS['wpdb'] = $database;
        // INSERT 0, stale takeover 0, overdue :failed claim $claimResult.
        $database->shouldReceive('prepare')->times(3)->andReturn('prepared');
        $database->shouldReceive('query')->times(3)->andReturn(0, 0, $claimResult);
        $this->token_manager->shouldReceive('get_expiration_time')->with(123)->andReturn(time() - 7200);
        $this->token_manager->shouldNotReceive('clear_tokens');

        [$result, $log] = $this->captureErrorLog(fn () => $this->refresh->refresh(123));
        $this->assertTrue($result);
        $this->assertSessionLockLog($log, $expectsLog);
    }

    public static function overdueClaimDbResultProvider(): array
    {
        return [
            'false overdue claim logs' => [false, true],
            'zero overdue claim is quiet contention' => [0, false],
        ];
    }

    public function testReleaseSessionLockStrictFalseVsZeroLogging(): void
    {
        foreach ([[false, true], [0, false]] as [$dbResult, $expectsLog]) {
            $database = Mockery::mock(\wpdb::class);
            $database->options = 'wp_options';
            $GLOBALS['wpdb'] = $database;
            $database->shouldReceive('prepare')->once()->andReturn('prepared');
            $database->shouldReceive('query')->once()->andReturn($dbResult);

            [, $log] = $this->captureErrorLog(fn () => $this->refresh->release_session_lock(123, 'owner'));
            $this->assertSessionLockLog($log, $expectsLog);
        }
    }

    private function captureErrorLog(callable $callback): array
    {
        $logFile = tempnam(sys_get_temp_dir(), 'oidc-lock-log-');
        $this->assertNotFalse($logFile);
        $previousLog = ini_set('error_log', $logFile);
        try {
            $return = $callback();
            $log = file_get_contents($logFile);
        } finally {
            ini_set('error_log', $previousLog);
            unlink($logFile);
        }
        return [$return, is_string($log) ? $log : ''];
    }

    private function assertSessionLockLog(string $log, bool $expectsLog): void
    {
        $this->assertStringNotContainsString('SENTINEL', $log);
        if ($expectsLog) {
            $this->assertStringContainsStringIgnoringCase('lock', $log);
        } else {
            $this->assertSame('', $log);
        }
    }
}
