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
use ReflectionClass;
use RuntimeException;
use Secure_OIDC_Login;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;
use WP_Session_Tokens;

/**
 * @covers Secure_OIDC_Login::handle_logout
 * @covers Secure_OIDC_Login::maybe_refresh_tokens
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

    protected function setUp(): void
    {
        parent::setUp();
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
        Functions\when('add_action')->justReturn(true);
        Functions\when('remove_action')->justReturn(true);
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

    private array $metaRows = [];
    private int $nextMetaId = 1000;
    private array $deletedMids = [];

    private function invokeEstablishLoginSession(array $tokensToStore, bool $remember = true, array $claims = []): string
    {
        $user = new \WP_User(42, 'alice', 'alice@example.com');
        $method = (new ReflectionClass(Secure_OIDC_Login::class))->getMethod('establish_login_session');
        $writer = \OIDC_Reset_Guard::begin_write();
        try {
            return $method->invoke($this->plugin, $user, $tokensToStore, $claims, $remember, $writer);
        } finally {
            \OIDC_Reset_Guard::end_write($writer);
        }
    }

    /**
     * Model user_meta rows with real meta IDs so receipt-based rollback is realistic.
     */
    private function stubUserMetaRows(): void
    {
        $this->metaRows = [];
        $this->deletedMids = [];
        foreach ($this->meta[42] ?? [] as $key => $value) {
            $this->metaRows[++$this->nextMetaId] = ['user_id' => 42, 'key' => $key, 'value' => $value];
        }

        Functions\when('get_user_meta')->alias(function ($id, $key, $single = true) {
            $matches = [];
            foreach ($this->metaRows as $row) {
                if ($row['user_id'] === (int) $id && $row['key'] === $key) {
                    $matches[] = $row['value'];
                }
            }
            return $single ? ($matches[0] ?? '') : $matches;
        });
        Functions\when('update_user_meta')->alias(function ($id, $key, $value) {
            foreach ($this->metaRows as $mid => $row) {
                if ($row['user_id'] === (int) $id && $row['key'] === $key) {
                    $this->metaRows[$mid]['value'] = $value;
                    $this->meta[(int) $id][$key] = $value;
                    return true;
                }
            }
            $mid = ++$this->nextMetaId;
            $this->metaRows[$mid] = ['user_id' => (int) $id, 'key' => $key, 'value' => $value];
            $this->meta[(int) $id][$key] = $value;
            return $mid;
        });
        Functions\when('add_user_meta')->alias(function ($id, $key, $value) {
            $mid = ++$this->nextMetaId;
            $this->metaRows[$mid] = ['user_id' => (int) $id, 'key' => $key, 'value' => $value];
            return $mid;
        });
        Functions\when('delete_user_meta')->alias(function ($id, $key, ...$rest) {
            $hasValue = !empty($rest);
            $value = $rest[0] ?? null;
            foreach ($this->metaRows as $mid => $row) {
                if ($row['user_id'] === (int) $id && $row['key'] === $key && (!$hasValue || $row['value'] === $value)) {
                    unset($this->metaRows[$mid]);
                }
            }
            $remaining = [];
            foreach ($this->metaRows as $row) {
                if ($row['user_id'] === (int) $id && $row['key'] === $key) {
                    $remaining[] = $row['value'];
                }
            }
            if ($remaining) {
                $this->meta[(int) $id][$key] = $remaining[0];
            } else {
                unset($this->meta[(int) $id][$key]);
            }
            return true;
        });
        Functions\when('get_metadata_by_mid')->alias(function ($type, $mid) {
            if (!isset($this->metaRows[$mid])) {
                return false;
            }
            $row = $this->metaRows[$mid];
            return (object) ['user_id' => $row['user_id'], 'meta_key' => $row['key'], 'meta_value' => $row['value']];
        });
    }

    private function removeProvisional(string $index, int $mid): int
    {
        if ('committed' === get_user_meta(42, $index, true)) {
            return 0;
        }
        $this->deletedMids[] = $mid;
        $row = $this->metaRows[$mid];
        unset($this->metaRows[$mid]);
        if (($this->meta[$row['user_id']][$row['key']] ?? null) === $row['value']) {
            unset($this->meta[$row['user_id']][$row['key']]);
        }
        return 1;
    }

    private function metaRowValues(string $key): array
    {
        $values = [];
        foreach ($this->metaRows as $row) {
            if ($row['user_id'] === 42 && $row['key'] === $key) {
                $values[] = $row['value'];
            }
        }
        return $values;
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

        $result = $this->invokeEstablishLoginSession(['access_token' => 'should-not-store']);

        $this->assertSame('rate_limited', $result);
        $this->assertNotSame('', \Secure_OIDC_Login::get_error_message($result));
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

    public function testLoginWriterLossAfterCookieDestroysOnlyIssuedSessionAndClearsCurrentUser(): void
    {
        $this->stubActionBus();
        $this->stubUserMetaRows();
        $db = $this->useWriterControlledWpdb();
        WP_Session_Tokens::$sessions[42]['prior-session'] = ['expiration' => time() + 3600];
        WP_Session_Tokens::$sessions[7]['other-user-session'] = ['expiration' => time() + 3600];

        \OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'prior-sid']);
        $priorSidHash = hash('sha256', 'prior-sid');
        $newSidHash = hash('sha256', 'cookie-loss-sid');
        $successorSidHash = hash('sha256', 'successor-sid');
        $priorMids = array_keys($this->metaRows);

        $held = false;
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-cookie-loss';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-cookie-loss')
            ->andReturnUsing(function () use (&$held, $newSidHash) {
                // Token/SID rollback and session destruction must precede lock release.
                $this->assertNotContains($newSidHash, $this->metaRowValues('oidc_sid_hash'));
                $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids);
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        $currentUsers = [];
        Functions\when('wp_set_current_user')->alias(function ($id) use (&$currentUsers) {
            $currentUsers[] = $id;
        });
        $successorMid = null;
        Functions\when('wp_set_auth_cookie')->alias(function ($id, $remember) use ($db, &$successorMid) {
            $this->assertSame(42, $id);
            $this->assertFalse($remember, 'Remember flag must pass through unchanged');
            WP_Session_Tokens::$sessions[42]['issued-token'] = ['expiration' => time() + 3600];
            do_action('set_auth_cookie', 'auth-cookie-value', time() + 3600, time() + 3600, 42, 'auth', 'issued-token');
            // A hook issuing a cookie for someone else must not overwrite capture.
            do_action('set_auth_cookie', 'foreign-cookie', time() + 3600, time() + 3600, 99, 'auth', 'foreign-token');
            // Simulate a reset completing during cookie issuance (writer row gone),
            // followed immediately by a successor login writing its own credentials.
            $db->drop_writer_updates = true;
            update_user_meta(42, OIDC_Token_Manager::META_ACCESS_TOKEN, 'successor-access-ciphertext');
            $successorMid = add_user_meta(42, 'oidc_sid_hash', hash('sha256', 'successor-sid'));
            update_user_meta(42, \OIDC_User_Index::sid_index_key(hash('sha256', 'successor-sid')), '1');
            return true;
        });

        $log = tmpfile();
        ini_set('error_log', stream_get_meta_data($log)['uri']);
        $result = $this->invokeEstablishLoginSession(
            ['access_token' => 'new-access', 'id_token' => 'new-id', 'expires_in' => 3600],
            false,
            ['sid' => 'cookie-loss-sid']
        );
        $logContents = stream_get_contents($log);
        ini_set('error_log', '');
        fclose($log);

        $this->assertSame('session_expired', $result);
        $this->assertFalse($held, 'Session lock must still be released after rollback');
        $this->assertSame([42, 0], $currentUsers);
        $this->assertSame([['user_id' => 42, 'token' => 'issued-token']], WP_Session_Tokens::$destroyed_tokens);
        $this->assertSame([], WP_Session_Tokens::$destroyed_user_ids, 'Other sessions must never be wiped');
        $this->assertArrayHasKey('prior-session', WP_Session_Tokens::$sessions[42]);
        $this->assertArrayNotHasKey('issued-token', WP_Session_Tokens::$sessions[42]);
        $this->assertArrayHasKey('other-user-session', WP_Session_Tokens::$sessions[7]);
        $this->assertSame([], $this->actionListeners['set_auth_cookie'] ?? []);
        $this->assertIsString($logContents);
        $this->assertStringNotContainsString('issued-token', $logContents);

        // Unchanged written values (id token) are rolled back; successor's access token survives.
        $this->assertSame([], $this->metaRowValues(OIDC_Token_Manager::META_ID_TOKEN));
        $this->assertSame(['successor-access-ciphertext'], $this->metaRowValues(OIDC_Token_Manager::META_ACCESS_TOKEN));
        // Only this attempt's two new rows (SID + index) are deleted by mid.
        $this->assertCount(2, $this->deletedMids);
        $this->assertNotContains($successorMid, $this->deletedMids);
        foreach ($this->deletedMids as $mid) {
            $this->assertIsInt($mid);
            $this->assertNotContains($mid, $priorMids, 'Pre-existing SID or index row must never be deleted by mid');
        }
        $sids = $this->metaRowValues('oidc_sid_hash');
        $this->assertContains($priorSidHash, $sids, 'Unrelated pre-existing SID must survive');
        $this->assertContains($successorSidHash, $sids, 'Successor SID must survive');
        $this->assertNotContains($newSidHash, $sids, 'Aborted login SID must be removed');
        $this->assertSame('1', get_user_meta(42, \OIDC_User_Index::sid_index_key($priorSidHash), true));
        $this->assertSame('', get_user_meta(42, \OIDC_User_Index::sid_index_key($newSidHash), true));
        $this->assertSame('1', get_user_meta(42, \OIDC_User_Index::sid_index_key($successorSidHash), true));
    }

    public function testLoginWriterLossAfterTokenStoreRollsBackBeforeStaleRefreshDeletion(): void
    {
        $this->stubUserMetaRows();
        $db = $this->useWriterControlledWpdb();
        \OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'prior-sid']);
        $priorSidHash = hash('sha256', 'prior-sid');
        $priorRefreshHash = $this->meta[42][OIDC_Token_Manager::META_REFRESH_TOKEN_HASH];

        $manager = new class($db) extends OIDC_Token_Manager {
            public function __construct(private object $db)
            {
            }

            public function store_tokens(int $user_id, array $tokens, ?array &$written = null): bool|WP_Error
            {
                $result = parent::store_tokens($user_id, $tokens, $written);
                // Reset lands right as token storage finishes.
                $this->db->drop_writer_updates = true;
                return $result;
            }
        };
        (new ReflectionClass(Secure_OIDC_Login::class))
            ->getProperty('token_manager')->setValue($this->plugin, $manager);

        $held = false;
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-store-loss';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-store-loss')
            ->andReturnUsing(function () use (&$held) {
                $this->assertSame('', get_user_meta(42, OIDC_Token_Manager::META_ACCESS_TOKEN, true));
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        Functions\expect('wp_set_current_user')->never();
        Functions\expect('wp_set_auth_cookie')->never();

        // Omitting refresh_token would normally trigger stale refresh deletion next.
        $result = $this->invokeEstablishLoginSession([
            'access_token' => 'aborted-access',
            'id_token' => 'aborted-id',
            'expires_in' => 3600,
        ], true, ['sid' => 'aborted-sid']);

        $this->assertSame('session_expired', $result);
        $this->assertFalse($held);
        $this->assertSame('', get_user_meta(42, OIDC_Token_Manager::META_ACCESS_TOKEN, true));
        $this->assertSame('', get_user_meta(42, OIDC_Token_Manager::META_ID_TOKEN, true));
        $this->assertSame('refresh_token_value', $this->manager->get_refresh_token(42));
        $this->assertSame($priorRefreshHash, get_user_meta(42, OIDC_Token_Manager::META_REFRESH_TOKEN_HASH, true));
        $this->assertSame([$priorSidHash], $this->metaRowValues('oidc_sid_hash'));
        $this->assertSame([], $this->deletedMids, 'No SID rows were inserted before the post-store guard');
    }

    public function testLoginWriterLossAfterSidAndCurrentUserRollsBackCredentialsAndSids(): void
    {
        $this->stubUserMetaRows();
        $db = $this->useWriterControlledWpdb();
        \OIDC_Backchannel_Logout::store_session_id(42, ['sid' => 'prior-sid']);
        $priorSidHash = hash('sha256', 'prior-sid');
        $newSidHash = hash('sha256', 'fresh-sid');
        $priorMids = array_keys($this->metaRows);

        $held = false;
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-sid-loss';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-sid-loss')
            ->andReturnUsing(function () use (&$held, $newSidHash) {
                $this->assertNotContains($newSidHash, $this->metaRowValues('oidc_sid_hash'));
                $this->assertSame('', get_user_meta(42, OIDC_Token_Manager::META_ACCESS_TOKEN, true));
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        $currentUsers = [];
        Functions\when('wp_set_current_user')->alias(function ($id) use (&$currentUsers, $db) {
            $currentUsers[] = $id;
            if (42 === $id) {
                // Identity reset retires this writer during set_current_user hooks.
                $db->drop_writer_updates = true;
            }
        });
        Functions\expect('wp_set_auth_cookie')->never();

        $result = $this->invokeEstablishLoginSession(
            ['access_token' => 'new-access', 'id_token' => 'new-id', 'expires_in' => 3600],
            true,
            ['sid' => 'fresh-sid']
        );

        $this->assertSame('session_expired', $result);
        $this->assertFalse($held);
        $this->assertSame([42, 0], $currentUsers, 'Current user must be reset after being set on lost writer');
        $this->assertSame([], WP_Session_Tokens::$destroyed_tokens);
        $this->assertSame('', get_user_meta(42, OIDC_Token_Manager::META_ACCESS_TOKEN, true));
        $this->assertSame('', get_user_meta(42, OIDC_Token_Manager::META_ID_TOKEN, true));
        $this->assertSame([$priorSidHash], $this->metaRowValues('oidc_sid_hash'));
        $this->assertSame('1', get_user_meta(42, \OIDC_User_Index::sid_index_key($priorSidHash), true));
        $this->assertSame('', get_user_meta(42, \OIDC_User_Index::sid_index_key($newSidHash), true));
        $this->assertSame('refresh_token_value', $this->manager->get_refresh_token(42));

        $this->assertCount(2, $this->deletedMids, 'Both new SID row and new index row deleted by mid');
        foreach ($this->deletedMids as $mid) {
            $this->assertIsInt($mid);
            $this->assertNotContains($mid, $priorMids, 'Pre-existing SID or index row must never be deleted by mid');
            $this->assertArrayNotHasKey($mid, $this->metaRows);
        }
    }

    public function testLoginCookieListenerRemovedOnSuccessAndCurrentUserKept(): void
    {
        $this->stubActionBus();
        $this->useWriterControlledWpdb();

        $currentUsers = [];
        Functions\when('wp_set_current_user')->alias(function ($id) use (&$currentUsers) {
            $currentUsers[] = $id;
        });
        Functions\when('wp_set_auth_cookie')->alias(function ($id, $remember) {
            $this->assertTrue($remember);
            do_action('set_auth_cookie', 'auth-cookie-value', time() + 3600, time() + 3600, $id, 'auth', 'session-token-abc');
            return true;
        });

        $result = $this->invokeEstablishLoginSession(['access_token' => 'new-access']);

        $this->assertSame('', $result);
        $this->assertSame([42], $currentUsers);
        $this->assertSame([], WP_Session_Tokens::$destroyed_tokens);
        $this->assertSame([], $this->actionListeners['set_auth_cookie'] ?? []);
    }

    public function testLoginCookieListenerRemovedWhenCookieIssuanceThrows(): void
    {
        $this->stubActionBus();
        $held = false;
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturnUsing(function () use (&$held) {
            $held = true;
            return 'owner-cookie-throw';
        });
        $refresh->shouldReceive('release_session_lock')->once()->with(42, 'owner-cookie-throw')
            ->andReturnUsing(function () use (&$held) {
                $held = false;
            });
        $this->setTokenRefresh($refresh);

        Functions\when('wp_set_current_user')->justReturn(null);
        Functions\when('wp_set_auth_cookie')->alias(function () {
            throw new RuntimeException('cookie issuance interrupted');
        });

        try {
            $this->invokeEstablishLoginSession(['access_token' => 'new-access']);
            $this->fail('Expected cookie issuance exception');
        } catch (RuntimeException $exception) {
            $this->assertSame('cookie issuance interrupted', $exception->getMessage());
        }

        $this->assertFalse($held);
        $this->assertSame([], $this->actionListeners['set_auth_cookie'] ?? []);
    }

    /**
     * @covers OIDC_User_Index::commit_login
     * @covers OIDC_User_Index::rollback_login_row
     * @covers OIDC_Backchannel_Logout::store_session_id
     */
    public function testSuccessorAdoptsSameSubjectAndSidBeforeStalledLoginRollsBack(): void
    {
        $this->stubUserMetaRows();
        $this->useWriterControlledWpdb();
        $claims = ['sub' => 'alice', 'sid' => 'shared-session'];
        $subject = update_user_meta(42, 'oidc_subject', 'alice');
        $ids = [];
        \OIDC_Backchannel_Logout::store_session_id(42, $claims, $ids);
        $this->assertCount(2, $ids);
        $refresh = Mockery::mock(OIDC_Token_Refresh::class);
        $refresh->shouldReceive('acquire_session_lock')->once()->andReturn('new-owner');
        $refresh->shouldReceive('release_session_lock')->once();
        $this->setTokenRefresh($refresh);
        Functions\when('wp_set_current_user')->justReturn(null);
        Functions\when('wp_set_auth_cookie')->justReturn(null);
        $this->assertSame('', $this->invokeEstablishLoginSession(['access_token' => 'replacement'], true, $claims));
        $reauth = [];
        \OIDC_Backchannel_Logout::store_session_id(42, $claims, $reauth);
        $this->assertSame([], $reauth);
        foreach ([$subject, ...$ids] as $mid) {
            \OIDC_User_Index::rollback_login_row($mid);
        }
        \OIDC_User_Index::rollback_login_row(999999);
        $this->assertSame('alice', get_user_meta(42, 'oidc_subject', true));
        $hash = hash('sha256', 'shared-session');
        $this->assertSame([$hash], $this->metaRowValues('oidc_sid_hash'));
        $this->assertSame('committed', get_user_meta(42, \OIDC_User_Index::sid_index_key($hash), true));
        $this->assertSame([], $this->deletedMids);
    }

    private function useWriterControlledWpdb(): object
    {
        $db = new class extends \wpdb {
            public bool $drop_writer_updates = false;
            public $remove;

            public function query($q)
            {
                if (str_starts_with($q, 'DELETE provisional')) {
                    return ($this->remove)(...$this->last_args);
                }
                if ($this->drop_writer_updates && str_starts_with((string) $q, 'UPDATE')) {
                    return 0;
                }
                return parent::query($q);
            }
        };
        $db->remove = $this->removeProvisional(...);
        $GLOBALS['wpdb'] = $db;
        return $db;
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
        $refresh->shouldReceive('acquire_session_lock')->never();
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
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturnUsing(function () use (&$held) {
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
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)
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
        $refresh->shouldReceive('acquire_session_lock')->once()->with(42)->andReturn(null);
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
        $refresh->shouldReceive('acquire_session_lock')->once()->andReturnUsing(function () use (&$held) {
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
