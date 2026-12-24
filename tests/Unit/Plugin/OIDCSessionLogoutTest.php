<?php
/**
 * Session and shared-token lifecycle tests.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use Brain\Monkey\Functions;
use Mockery;
use OIDC_Client;
use OIDC_Token_Manager;
use OIDC_Token_Refresh;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use ReflectionClass;
use RuntimeException;
use Secure_OIDC_Login;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;
use WP_Session_Tokens;

/**
 * @covers Secure_OIDC_Login::handle_logout
 * @covers Secure_OIDC_Login::maybe_refresh_tokens
 * @covers OIDC_Token_Manager::get_last_session_snapshot
 * @covers OIDC_Token_Manager::last_session_snapshot_query
 * @covers OIDC_Token_Manager::clear_last_session_tokens
 * @covers OIDC_Token_Refresh::acquire_session_lock
 * @covers OIDC_Token_Refresh::acquire_logout_session_lock
 * @covers OIDC_Token_Refresh::defer_logout_cleanup
 * @covers OIDC_Token_Refresh::register_deferred_session_work
 * @covers OIDC_Token_Refresh::run_deferred_session_work
 * @covers OIDC_Token_Refresh::retry_logout_cleanup
 */
class OIDCSessionLogoutTest extends OIDCTestCase
{
    private Secure_OIDC_Login $plugin;
    private OIDC_Token_Manager $manager;
    private OIDC_Client&Mockery\MockInterface $client;
    private array $meta = [];
    private array $actionListeners = [];
    private int $revocationListenerAdds = 0;
    private int $revocationCallbackRuns = 0;
    private array $environment = [];
    private mixed $previousDatabase;
    /** @var resource */
    private $errorLog;
    private string $previousErrorLog;

    protected function setUp(): void
    {
        parent::setUp();
        $this->errorLog = tmpfile();
        $this->previousErrorLog = (string) ini_get('error_log');
        ini_set('error_log', stream_get_meta_data($this->errorLog)['uri']);
        WP_Session_Tokens::reset();
        $this->previousDatabase = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = new \wpdb();
        foreach (['ENABLE_AUTO_TOKEN_REFRESH', 'ENABLE_SINGLE_LOGOUT', 'END_SESSION_ENDPOINT', 'CLIENT_ID'] as $key) {
            $name = 'SECURE_OIDC_' . $key;
            $this->environment[$name] = getenv($name);
            putenv($name);
        }

        Functions\when('get_option')->justReturn(['enable_auto_token_refresh' => true]);
        Functions\when('is_user_logged_in')->justReturn(true);
        Functions\when('get_current_user_id')->justReturn(42);
        Functions\when('wp_salt')->justReturn('test-salt-value-for-unit-testing');
        Functions\when('wp_cache_delete')->justReturn(true);
        Functions\when('get_user_meta')->alias(fn($id, $key) => $this->meta[$id][$key] ?? '');
        Functions\when('update_user_meta')->alias(function ($id, $key, $value) {
            $this->meta[$id][$key] = $value;
            return true;
        });
        Functions\when('delete_user_meta')->alias(function ($id, $key) {
            unset($this->meta[$id][$key]);
            return true;
        });

        $this->manager = new OIDC_Token_Manager();
        $this->client = Mockery::mock(OIDC_Client::class);
        $reflection = new ReflectionClass(Secure_OIDC_Login::class);
        $this->plugin = $reflection->newInstanceWithoutConstructor();
        $reflection->getProperty('token_manager')->setValue($this->plugin, $this->manager);
        $reflection->getProperty('token_refresh')->setValue(
            $this->plugin,
            new OIDC_Token_Refresh($this->client, $this->manager)
        );
        $this->assertTrue($this->manager->store_tokens(42, ['expires_in' => -60] + $this->getSampleTokenResponse()));
    }

    protected function tearDown(): void
    {
        foreach ($this->environment as $name => $value) {
            putenv(false === $value ? $name : $name . '=' . $value);
        }
        if (null === $this->previousDatabase) {
            unset($GLOBALS['wpdb']);
        } else {
            $GLOBALS['wpdb'] = $this->previousDatabase;
        }
        WP_Session_Tokens::reset();
        ini_set('error_log', $this->previousErrorLog);
        fclose($this->errorLog);
        parent::tearDown();
    }

    public function testRemainingBrowserCanRefreshAfterOrdinaryLogout(): void
    {
        // Core already removed browser one before invoking the logout hook.
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        $before = $this->meta[42];
        $this->plugin->handle_logout(42);
        $this->assertSame($before, $this->meta[42]);

        $this->client->shouldReceive('refresh_token')->once()->with('refresh_token_value')->andReturn([
            'access_token' => 'new-access',
            'refresh_token' => 'new-refresh',
        ]);
        $this->plugin->maybe_refresh_tokens();
        $this->assertSame('new-access', $this->manager->get_access_token(42));
        $this->assertSame('new-refresh', $this->manager->get_refresh_token(42));
        $this->assertCount(1, WP_Session_Tokens::$sessions[42]);
    }

    public function testLastOrdinaryLogoutClearsSharedTokensEvenWhenAnotherUserIsOnline(): void
    {
        WP_Session_Tokens::$sessions[7] = [['expiration' => time() + 3600]];
        $this->plugin->handle_logout(42);
        $this->assertSame([], $this->meta[42]);
        $this->assertCount(1, WP_Session_Tokens::$sessions[7]);
    }

    /** @dataProvider remainingSessions */
    public function testSingleLogoutSendsHintRegardlessOfRemainingSessions(bool $remaining): void
    {
        if ($remaining) {
            WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        }
        $before = $this->meta[42];
        Functions\when('get_option')->justReturn([
            'enable_single_logout' => true,
            'end_session_endpoint' => 'https://idp.example.com/logout',
            'client_id' => 'test-client',
        ]);
        Functions\when('home_url')->justReturn('https://site.example.com/');
        $redirect = new RuntimeException('Redirect intercepted');
        Functions\when('wp_redirect')->alias(function ($url) use ($redirect) {
            $this->assertStringStartsWith('https://idp.example.com/logout?', $url);
            parse_str(parse_url($url, PHP_URL_QUERY), $params);
            $this->assertSame($this->getSampleTokenResponse()['id_token'], $params['id_token_hint']);
            $this->assertSame('https://site.example.com/', $params['post_logout_redirect_uri']);
            $this->assertSame('test-client', $params['client_id']);
            throw $redirect;
        });

        try {
            $this->plugin->handle_logout(42);
            $this->fail('Missing IdP logout redirect');
        } catch (RuntimeException $exception) {
            $this->assertSame($redirect, $exception);
        }
        $this->assertSame($remaining ? $before : [], $this->meta[42]);
    }

    public static function remainingSessions(): array
    {
        return ['last browser' => [false], 'another browser' => [true]];
    }

    public function testTemporaryRefreshFailureKeepsCurrentBrowserAndTokens(): void
    {
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        $before = $this->meta[42];
        $this->client->shouldReceive('refresh_token')->once()->andReturn(new WP_Error('http_request_failed', 'Timeout'));
        Functions\expect('wp_logout')->never();
        Functions\expect('wp_safe_redirect')->never();

        $this->plugin->maybe_refresh_tokens();

        $this->assertSame($before, $this->meta[42]);
        $this->assertCount(1, WP_Session_Tokens::$sessions[42]);
    }

    public function testRevokedSessionsLogOutCurrentBrowserBeforeLoginRedirect(): void
    {
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600], ['expiration' => time() + 7200]];
        $this->client->shouldReceive('refresh_token')->once()->andReturn(new WP_Error('invalid_grant', 'Revoked'));
        $loggedOut = false;
        Functions\when('wp_logout')->alias(function () use (&$loggedOut) {
            $this->assertSame([], WP_Session_Tokens::get_instance(42)->get_all());
            $this->assertSame([], $this->meta[42]);
            $loggedOut = true;
        });
        Functions\when('wp_login_url')->justReturn('https://site.example.com/wp-login.php');
        Functions\when('wp_safe_redirect')->alias(function ($url) use (&$loggedOut) {
            $this->assertTrue($loggedOut);
            $this->assertSame('https://site.example.com/wp-login.php', $url);
            throw new RuntimeException('Login redirect intercepted');
        });

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Login redirect intercepted');
        $this->plugin->maybe_refresh_tokens();
    }

    public function testImmediateInvalidGrantSloRedirectsViaLogoutHandlerWithPreservedHint(): void
    {
        $this->stubActionBus();
        add_action('wp_logout', [$this->plugin, 'handle_logout'], 10, 1);
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600], ['expiration' => time() + 7200]];
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'enable_single_logout' => true,
            'end_session_endpoint' => 'https://idp.example.com/logout',
            'client_id' => 'test-client',
        ]);
        Functions\when('home_url')->justReturn('https://site.example.com/');

        $this->client->shouldReceive('refresh_token')->once()->andReturn(new WP_Error('invalid_grant', 'Revoked'));
        $loggedOut = false;
        Functions\when('wp_logout')->alias(function () use (&$loggedOut) {
            $this->assertSame([], WP_Session_Tokens::get_instance(42)->get_all());
            $this->assertSame([], $this->meta[42]);
            $loggedOut = true;
            // WordPress fires wp_logout, dispatching to the registered handler.
            do_action('wp_logout', 42);
        });
        Functions\expect('wp_safe_redirect')->never();
        $redirect = new RuntimeException('IdP logout redirect intercepted');
        $capturedUrl = null;
        Functions\when('wp_redirect')->alias(function ($url) use ($redirect, &$capturedUrl) {
            $capturedUrl = $url;
            throw $redirect;
        });

        try {
            $this->plugin->maybe_refresh_tokens();
            $this->fail('Expected IdP logout redirect');
        } catch (RuntimeException $exception) {
            $this->assertSame($redirect, $exception);
        }

        $this->assertTrue($loggedOut);
        $this->assertSame(1, $this->revocationListenerAdds);
        $this->assertSame(1, $this->revocationCallbackRuns);
        $this->assertSame([], $this->actionListeners['secure_oidc_before_session_revocation']);
        $this->assertIsString($capturedUrl);
        $this->assertStringStartsWith('https://idp.example.com/logout?', $capturedUrl);
        parse_str(parse_url($capturedUrl, PHP_URL_QUERY), $params);
        $this->assertSame($this->getSampleTokenResponse()['id_token'], $params['id_token_hint']);
        $this->assertSame('https://site.example.com/', $params['post_logout_redirect_uri']);
        $this->assertSame('test-client', $params['client_id']);
        $this->assertSame([], $this->meta[42]);
        $this->assertSame([], WP_Session_Tokens::get_instance(42)->get_all());
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testImmediateInvalidGrantWithSloDisabledClearsThroughLogoutHandlerAndRedirectsToLogin(): void
    {
        $this->stubActionBus();
        add_action('wp_logout', [$this->plugin, 'handle_logout'], 10, 1);
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'enable_single_logout' => false,
            'end_session_endpoint' => 'https://idp.example.com/logout',
        ]);

        $this->client->shouldReceive('refresh_token')->once()->andReturn(new WP_Error('invalid_grant', 'Revoked'));
        $loggedOut = false;
        Functions\when('wp_logout')->alias(function () use (&$loggedOut) {
            $loggedOut = true;
            do_action('wp_logout', 42);
        });
        Functions\expect('wp_redirect')->never();
        Functions\when('wp_login_url')->justReturn('https://site.example.com/wp-login.php');
        $redirect = new RuntimeException('Login redirect intercepted');
        Functions\when('wp_safe_redirect')->alias(function ($url) use (&$loggedOut, $redirect) {
            $this->assertTrue($loggedOut);
            $this->assertSame('https://site.example.com/wp-login.php', $url);
            throw $redirect;
        });

        try {
            $this->plugin->maybe_refresh_tokens();
            $this->fail('Expected login redirect');
        } catch (RuntimeException $exception) {
            $this->assertSame($redirect, $exception);
        }

        $this->assertTrue($loggedOut);
        $this->assertSame(0, $this->revocationListenerAdds);
        $this->assertSame(0, $this->revocationCallbackRuns);
        $this->assertSame([], $this->actionListeners['secure_oidc_before_session_revocation'] ?? []);
        $this->assertSame([], $this->meta[42]);
        $this->assertSame([], WP_Session_Tokens::get_instance(42)->get_all());
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
    }

    public function testShutdownInvalidGrantWithSloClearsTokensWithoutLogoutOrRedirect(): void
    {
        $this->stubActionBus();
        $this->assertTrue($this->manager->store_tokens(42, ['expires_in' => 120] + $this->getSampleTokenResponse()));
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        Functions\when('get_option')->justReturn([
            'enable_auto_token_refresh' => true,
            'enable_single_logout' => true,
            'end_session_endpoint' => 'https://idp.example.com/logout',
        ]);

        $this->client->shouldReceive('refresh_token')->once()->andReturn(new WP_Error('invalid_grant', 'Revoked'));
        Functions\expect('wp_logout')->never();
        Functions\expect('wp_redirect')->never();
        Functions\expect('wp_safe_redirect')->never();

        // Synchronous phase defers refresh and removes the SLO listener at once.
        $this->plugin->maybe_refresh_tokens();
        $this->assertSame(1, $this->revocationListenerAdds);
        $this->assertSame([], $this->actionListeners['secure_oidc_before_session_revocation']);
        $this->assertNotEmpty($this->meta[42]);

        // Run the real shutdown callback registered by schedule_deferred_refresh().
        do_action('shutdown');

        $this->assertSame(0, $this->revocationCallbackRuns);
        $this->assertSame([], $this->meta[42]);
        $this->assertSame([], WP_Session_Tokens::get_instance(42)->get_all());
        $this->assertSame([42], WP_Session_Tokens::$destroyed_user_ids);
    }

    private function invokeEstablishLoginSession(array $tokensToStore, bool $remember = true): string
    {
        $user = new \WP_User(42, 'alice', 'alice@example.com');
        $method = (new ReflectionClass(Secure_OIDC_Login::class))->getMethod('establish_login_session');
        return $method->invoke($this->plugin, $user, $tokensToStore, [], $remember);
    }

    private function setTokenRefresh(object $refresh): void
    {
        (new ReflectionClass(Secure_OIDC_Login::class))
            ->getProperty('token_refresh')
            ->setValue($this->plugin, $refresh);
    }

    public function testLoginCriticalSectionHoldsLockThroughWritesAndCookieThenReleases(): void
    {
        $held = false;
        $cookieCalled = false;

        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)
            ->andReturnUsing(function () use (&$held) {
                $held = true;
                return 'owner-login-1';
            });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-login-1')
            ->andReturnUsing(function () use (&$held) {
                $this->assertTrue($held);
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        Functions\expect('wp_set_current_user')->once()->with(42);
        Functions\when('wp_set_auth_cookie')->alias(function ($id, $remember) use (&$held, &$cookieCalled) {
            $this->assertTrue($held, 'Auth cookie must be set under the session claim');
            $this->assertSame(42, $id);
            $this->assertTrue($remember);
            $this->assertSame('new-access', $this->manager->get_access_token(42));
            $cookieCalled = true;
            return true;
        });

        $result = $this->invokeEstablishLoginSession([
            'access_token' => 'new-access',
            'id_token' => 'new-id',
            'refresh_token' => 'new-refresh',
            'expires_in' => 3600,
        ]);

        $this->assertSame('', $result);
        $this->assertFalse($held);
        $this->assertTrue($cookieCalled);
        $this->assertSame('new-access', $this->manager->get_access_token(42));
    }

    public function testLoginContentionRefusesWithoutCredentialOrCookieWrites(): void
    {
        $before = $this->meta[42];
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturn(null);
        $refresh->shouldReceive('release_session_lock')->never();
        $this->setTokenRefresh($refresh);

        Functions\expect('wp_set_auth_cookie')->never();
        Functions\expect('wp_set_current_user')->never();

        $this->invokeEstablishLoginSession(['access_token' => 'should-not-store']);
        $this->assertSame($before, $this->meta[42]);
    }

    public function testLoginStorageFailureReleasesLockBeforeCallerErrorHandling(): void
    {
        $held = false;
        $before = $this->meta[42];
        $manager = Mockery::mock(OIDC_Token_Manager::class)->makePartial();
        $manager->shouldReceive('store_tokens')->once()->andReturnUsing(function () use (&$held) {
            $this->assertTrue($held);
            return new WP_Error('oidc_encryption_failed', 'Encryption failed');
        });
        (new ReflectionClass(Secure_OIDC_Login::class))
            ->getProperty('token_manager')->setValue($this->plugin, $manager);

        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-fail';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-fail')
            ->andReturnUsing(function () use (&$held) {
                $this->assertTrue($held);
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        Functions\expect('wp_set_auth_cookie')->never();
        $log = tmpfile();
        ini_set('error_log', stream_get_meta_data($log)['uri']);
        $result = $this->invokeEstablishLoginSession(['access_token' => 'new-access']);
        ini_set('error_log', '');

        $this->assertSame('token_storage_failed', $result);
        $this->assertFalse($held, 'Lock must be released before handle_error redirect');
        $this->assertSame($before, $this->meta[42], 'Failed store must not delete prior refresh credentials');
        $this->assertSame('refresh_token_value', $this->manager->get_refresh_token(42));
        fclose($log);
    }

    public function testLastOrdinaryLogoutClearsPartialTokenLeftovers(): void
    {
        $this->meta[42] = [
            OIDC_Token_Manager::META_EXPIRES_AT => time() - 10,
            OIDC_Token_Manager::META_REFRESH_TOKEN_HASH => str_repeat('a', 64),
        ];

        $this->plugin->handle_logout(42);

        $this->assertSame([], $this->meta[42]);
    }

    public function testLoginWithoutNewRefreshTokenDropsStaleStoredRefreshToken(): void
    {
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->andReturn('owner-no-rt');
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-no-rt');
        $this->setTokenRefresh($refresh);
        Functions\when('wp_set_current_user')->justReturn(null);
        Functions\when('wp_set_auth_cookie')->justReturn(true);

        $this->assertTrue($this->manager->has_refresh_token(42));
        $result = $this->invokeEstablishLoginSession([
            'access_token' => 'fresh-access',
            'id_token' => 'fresh-id',
            'expires_in' => 3600,
        ], false);

        $this->assertSame('', $result);
        $this->assertFalse($this->manager->has_refresh_token(42));
        $this->assertTrue(is_wp_error($this->manager->get_refresh_token(42)));
        $this->assertSame('fresh-access', $this->manager->get_access_token(42));
    }

    public function testLogoutSkipsLockAndKeepsTokensWhenOtherSessionsRemain(): void
    {
        WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        $before = $this->meta[42];
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_logout_session_lock')->never();
        $refresh->shouldReceive('release_session_lock')->never();
        $this->setTokenRefresh($refresh);

        $this->plugin->handle_logout(42);

        $this->assertSame($before, $this->meta[42]);
    }

    public function testLogoutRechecksSessionsUnderClaimBeforeClearing(): void
    {
        $held = false;
        $deletedCount = 0;
        Functions\when('delete_user_meta')->alias(function ($userId, $key) use (&$held, &$deletedCount) {
            $this->assertTrue($held, 'Shared tokens cleared only under session claim');
            ++$deletedCount;
            unset($this->meta[$userId][$key]);
            return true;
        });

        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_logout_session_lock')->once()->with(42, true)->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-logout';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-logout')
            ->andReturnUsing(function () use (&$held) {
                $this->assertTrue($held);
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        $this->plugin->handle_logout(42);

        $this->assertGreaterThan(0, $deletedCount);
        $this->assertFalse($held);
        $this->assertSame([], $this->meta[42]);
    }

    public function testLogoutLastSessionRecheckFindsNewSessionAndKeepsTokens(): void
    {
        $before = $this->meta[42];
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_logout_session_lock')->once()->with(42, true)
            ->andReturnUsing(function () {
                // A concurrent browser signs in while this logout waits on the lock.
                WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
                return 'owner-recheck';
            });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-recheck');
        $this->setTokenRefresh($refresh);

        $this->plugin->handle_logout(42);

        $this->assertSame($before, $this->meta[42]);
    }

    public static function logoutCleanupRetryCases(): array
    {
        return [
            'recovery after response' => ['recovered', 2, true],
            'database stays down' => ['unavailable', 2, false],
            'retry cannot claim a busy lock' => ['busy', 2, false],
            'new sign-in ended before retry' => ['new credentials', 2, false],
            'active session before retry' => ['other session', 2, false],
            'session row missed by the cache' => ['stored session', 2, false],
            'initial snapshot unavailable' => ['no initial snapshot', 1, false],
            'database cannot verify user metadata' => ['unsupported metadata', 1, false],
            'delete query fails after recovery' => ['delete failure', 2, false],
            'response cannot finish' => ['handoff failed', 1, false],
        ];
    }

    #[DataProvider('logoutCleanupRetryCases')]
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testFailedLastLogoutCleanupRetriesOnlyAfterHandoffAndPreservesOtherCredentials(
        string $scenario,
        int $expectedClaims,
        bool $clearsTokens
    ): void {
        $finished = false;
        $shutdown = [];
        $claims = 0;
        fseek($this->errorLog, 0, SEEK_END);
        $finishFunction = 'recovered' === $scenario ? 'litespeed_finish_request' : 'fastcgi_finish_request';
        Functions\when($finishFunction)->alias(function () use ($scenario, &$finished) {
            $this->assertNotEmpty($this->meta[42], 'The response must finish before credential deletion.');
            $finished = 'handoff failed' !== $scenario;
            return $finished;
        });
        Functions\when('add_action')->alias(static function ($hook, $callback) use (&$shutdown) {
            if ('shutdown' === $hook) {
                $shutdown[] = $callback;
            }
            return true;
        });

        $snapshot = fn() => hash('sha256', json_encode($this->meta[42], JSON_THROW_ON_ERROR));
        $GLOBALS['wpdb'] = new class(
            function (string $query, array $arguments) use ($scenario, $snapshot, &$claims, &$finished): int|false {
                if (str_starts_with($query, 'INSERT')) {
                    if (1 === ++$claims) {
                        return false;
                    }
                    $this->assertTrue($finished);
                    return match ($scenario) {
                        'busy' => 0,
                        'unavailable' => false,
                        default => 1,
                    };
                }
                if (str_starts_with($query, 'UPDATE')) {
                    return 0;
                }
                if (str_starts_with($query, 'DELETE credentials')) {
                    if ('delete failure' === $scenario) {
                        return false;
                    }
                    if ('stored session' === $scenario || $arguments[0][0] !== $snapshot()) {
                        return 0;
                    }
                    $deleted = count($this->meta[42]);
                    $this->meta[42] = [];
                    return $deleted;
                }
                return 1;
            },
            function () use ($scenario, $snapshot): ?string {
                return 'no initial snapshot' === $scenario ? null : $snapshot();
            }
        ) extends \wpdb {
            private bool $suppressed = false;

            public function suppress_errors(bool $suppress = true): bool
            {
                $previous = $this->suppressed;
                $this->suppressed = $suppress;
                return $previous;
            }

            public function __construct(private \Closure $execute, private \Closure $read)
            {
            }

            public function query($query)
            {
                return ($this->execute)($query, $this->last_args);
            }

            public function get_var($query): ?string
            {
                return ($this->read)();
            }
        };
        if ('unsupported metadata' === $scenario) {
            $GLOBALS['wpdb']->usermeta = '';
        }

        $before = $this->meta[42];
        $this->plugin->handle_logout(42);
        $this->assertSame($before, $this->meta[42]);
        $this->assertSame(1, $claims);

        if ('new credentials' === $scenario) {
            $this->assertTrue($this->manager->store_tokens(42, $this->getSampleTokenResponse()));
            $before = $this->meta[42];
        } elseif ('other session' === $scenario) {
            WP_Session_Tokens::$sessions[42] = [['expiration' => time() + 3600]];
        }
        foreach ($shutdown as $callback) {
            $callback();
            $callback();
        }

        $this->assertSame($expectedClaims, $claims);
        $this->assertSame($clearsTokens ? [] : $before, $this->meta[42]);
        $log = stream_get_contents($this->errorLog);
        $this->assertSame(
            'unavailable' === $scenario ? 2 : 1,
            substr_count($log, '[Secure OIDC Login] Session lock insert failed')
        );
        $this->assertSame(
            'delete failure' === $scenario ? 1 : 0,
            substr_count($log, '[Secure OIDC Login] Logout cleanup retry failed')
        );
    }

    public function testLogoutContentionAvoidsUnguardedClearAndStillRedirectsWithSloHint(): void
    {
        $before = $this->meta[42];
        Functions\when('get_option')->justReturn([
            'enable_single_logout' => true,
            'end_session_endpoint' => 'https://idp.example.com/logout',
            'client_id' => 'test-client',
        ]);
        Functions\when('home_url')->justReturn('https://site.example.com/');

        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_logout_session_lock')->once()->with(42, true)->andReturn(null);
        $refresh->shouldReceive('release_session_lock')->never();
        $this->setTokenRefresh($refresh);

        $redirect = new RuntimeException('SLO redirect intercepted');
        $capturedUrl = null;
        Functions\when('wp_redirect')->alias(function ($url) use ($redirect, &$capturedUrl) {
            $capturedUrl = $url;
            throw $redirect;
        });

        try {
            $this->plugin->handle_logout(42);
            $this->fail('Expected IdP logout redirect');
        } catch (RuntimeException $exception) {
            $this->assertSame($redirect, $exception);
        }

        parse_str((string) parse_url((string) $capturedUrl, PHP_URL_QUERY), $params);
        $this->assertSame($this->getSampleTokenResponse()['id_token'], $params['id_token_hint']);
        $this->assertSame($before, $this->meta[42], 'Contended logout must not clear tokens unguarded');
    }

    public function testRevokedSessionsSkipRedundantClearAndStillUseRevocationHintAfterRelease(): void
    {
        Functions\when('get_option')->justReturn([
            'enable_single_logout' => true,
            'end_session_endpoint' => 'https://idp.example.com/logout',
        ]);
        Functions\when('home_url')->justReturn('https://site.example.com/');
        $this->manager->clear_tokens(42);

        $manager = Mockery::mock(OIDC_Token_Manager::class)->makePartial();
        $manager->shouldReceive('clear_tokens')->never();
        (new ReflectionClass(Secure_OIDC_Login::class))
            ->getProperty('token_manager')->setValue($this->plugin, $manager);

        $held = false;
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_logout_session_lock')->once()->with(42, false)->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-revoked';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-revoked')
            ->andReturnUsing(function () use (&$held) {
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        $reflection = new ReflectionClass(Secure_OIDC_Login::class);
        $prop = $reflection->getProperty('revocation_id_tokens');
        $prop->setValue($this->plugin, [42 => 'handoff-id-token']);
        $reflection->getProperty('revocation_logouts')->setValue($this->plugin, [42 => true]);

        $redirect = new RuntimeException('Redirect intercepted');
        $capturedUrl = null;
        Functions\when('wp_redirect')->alias(function ($url) use ($redirect, &$capturedUrl, &$held) {
            $this->assertFalse($held, 'Lock must never be held across logout redirect');
            $capturedUrl = $url;
            throw $redirect;
        });

        try {
            $this->plugin->handle_logout(42);
            $this->fail('Expected IdP logout redirect');
        } catch (RuntimeException $exception) {
            $this->assertSame($redirect, $exception);
        }

        parse_str((string) parse_url((string) $capturedUrl, PHP_URL_QUERY), $params);
        $this->assertSame('handoff-id-token', $params['id_token_hint']);
        $this->assertFalse($held);
        $this->assertSame([], $prop->getValue($this->plugin));
    }

    private function stubActionBus(): void
    {
        Functions\when('add_action')->alias(function ($hook, $callback, $priority = 10, $accepted = 1) {
            $this->actionListeners[$hook][] = ['callback' => $callback, 'accepted' => $accepted];
            if ('secure_oidc_before_session_revocation' === $hook) {
                ++$this->revocationListenerAdds;
            }
            return true;
        });
        Functions\when('remove_action')->alias(function ($hook, $callback) {
            foreach ($this->actionListeners[$hook] ?? [] as $index => $listener) {
                if ($listener['callback'] === $callback) {
                    unset($this->actionListeners[$hook][$index]);
                }
            }
            $this->actionListeners[$hook] = array_values($this->actionListeners[$hook] ?? []);
            return true;
        });
        Functions\when('do_action')->alias(function ($hook, ...$args) {
            foreach ($this->actionListeners[$hook] ?? [] as $listener) {
                if ('secure_oidc_before_session_revocation' === $hook) {
                    // Must fire before sessions and stored tokens are wiped.
                    $this->assertNotEmpty(WP_Session_Tokens::get_instance($args[0])->get_all());
                    $this->assertNotEmpty($this->meta[$args[0]]);
                    ++$this->revocationCallbackRuns;
                }
                ($listener['callback'])(...array_slice($args, 0, $listener['accepted']));
            }
        });
    }
}
