<?php
/**
 * Callback rate limiting and browser binding.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use Brain\Monkey\Functions;
use OIDC_Client;
use OIDC_Rate_Limiter;
use OIDC_State_Binding;
use OIDC_Token_Manager;
use OIDC_Token_Refresh;
use OIDC_User_Handler;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use ReflectionClass;
use RuntimeException;
use SecureOIDCLogin\Tests\OIDCTestCase;
use Secure_OIDC_Login;
use WP_Error;
use WP_User;

/**
 * The production callback sends Set-Cookie headers, so run before any runner output.
 *
 * @covers Secure_OIDC_Login::handle_callback
 */
#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
class OIDCCallbackTest extends OIDCTestCase
{
    private Secure_OIDC_Login $plugin;
    private array $transients = [];
    private CallbackResetGuardWpdb $guardDb;
    private mixed $previousDb;

    /** @var resource */
    private $errorLog;

    protected function setUp(): void
    {
        parent::setUp();

        // Keep expected sign-in errors out of PHPUnit's child-process stderr.
        $this->errorLog = tmpfile();
        ini_set('error_log', stream_get_meta_data($this->errorLog)['uri']);
        putenv('SECURE_OIDC_RATE_LIMIT_ATTEMPTS=10');
        $_SERVER['REMOTE_ADDR'] = '192.0.2.42';
        Functions\stubs([
            'is_ssl' => true,
            'wp_salt' => 'callback-test-salt',
            'get_option' => static fn() => [],
            'get_transient' => fn($key) => $this->transients[$key] ?? false,
            'set_transient' => function ($key, $value) {
                $this->transients[$key] = $value;
                return true;
            },
            'delete_transient' => function ($key) {
                unset($this->transients[$key]);
                return true;
            },
            'wp_login_url' => 'https://example.com/wp-login.php',
            'add_query_arg' => static fn($key, $value, $url) => "$url?$key=$value",
            'wp_redirect' => static fn($url) => throw new RuntimeException($url),
        ]);

        $class = new ReflectionClass(Secure_OIDC_Login::class);
        $this->plugin = $class->newInstanceWithoutConstructor();
        $class->getProperty('rate_limiter')->setValue($this->plugin, new OIDC_Rate_Limiter());

        $this->previousDb = $GLOBALS['wpdb'] ?? null;
        $this->guardDb = new CallbackResetGuardWpdb();
        $GLOBALS['wpdb'] = $this->guardDb;
    }

    protected function tearDown(): void
    {
        if (null === $this->previousDb) {
            unset($GLOBALS['wpdb']);
        } else {
            $GLOBALS['wpdb'] = $this->previousDb;
        }
        parent::tearDown();
    }

    public function testUnboundCallbacksCannotBlockAnotherFlowFromTheSameIp(): void
    {
        $this->expectRejectedExchanges(1);
        for ($i = 1; $i <= 11; ++$i) {
            $_GET = ['code' => 'bad-code'];
            $this->assertRedirectError('missing_state');

            $_GET['state'] = "unknown-$i";
            $this->assertRedirectError('invalid_state');

            $this->startFlow($i);
            $_COOKIE[Secure_OIDC_Login::STATE_COOKIE_HOST] = 'wrong-cookie';
            $this->assertRedirectError('state_binding_failed');
        }

        $this->startFlow(12);
        $this->assertRedirectError('token_exchange_failed');
    }

    public function testBoundBadCodesAreThrottledBeforeAnotherExchange(): void
    {
        $this->expectRejectedExchanges(10);
        for ($i = 1; $i <= 10; ++$i) {
            $this->startFlow($i);
            $this->assertRedirectError('token_exchange_failed');
        }

        $this->startFlow(11);
        $this->assertRedirectError('rate_limited');

        // Even during lockout, a request without state fails binding first.
        $_GET = [];
        $this->assertRedirectError('missing_state');
    }

    public static function lockoutExpiryCases(): array
    {
        return [
            'known expiry' => [true],
            'lockout evicted before expiry lookup' => [false],
        ];
    }

    #[DataProvider('lockoutExpiryCases')]
    public function testThrottledCallbackDiscardsOnlyTheConsumedFlow(bool $hasExpiry): void
    {
        $limiter = $this->createMock(OIDC_Rate_Limiter::class);
        $limiter->expects($this->once())->method('is_rate_limited')->with('callback')->willReturn(true);
        $limiter->expects($this->once())->method('get_lockout_expiry')->with('callback')
            ->willReturn($hasExpiry ? time() + 60 : false);
        $limiter->expects($this->never())->method('record_attempt');
        (new ReflectionClass($this->plugin))->getProperty('rate_limiter')->setValue($this->plugin, $limiter);
        $this->expectRejectedExchanges(0);

        $this->startFlow(1);
        $otherFlow = $this->transients;
        $this->startFlow(2);
        $this->assertRedirectError('rate_limited');
        $this->assertSame($otherFlow, $this->transients);
    }

    public function testInitiateLoginFailsClosedWhenGenerationUnavailable(): void
    {
        $this->guardDb->generation = null;
        Functions\when('get_option')->justReturn([
            'client_id' => 'client-id',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
        ]);
        Functions\stubs([
            'home_url' => static fn() => 'https://example.com',
            'wp_generate_password' => static fn() => str_repeat('a', 32),
        ]);

        try {
            $this->plugin->initiate_login();
            $this->fail('Expected a login redirect.');
        } catch (RuntimeException $redirect) {
            $this->assertSame('https://example.com/wp-login.php?oidc_error=session_expired', $redirect->getMessage());
        }

        foreach (array_keys($this->transients) as $key) {
            $this->assertStringStartsNotWith('oidc_state_', (string) $key);
        }
    }

    public function testInitiateLoginStoresGenerationAlongsideHash(): void
    {
        $generation = '0123456789abcdef0123456789abcdef';
        $this->guardDb->generation = $generation;
        Functions\when('get_option')->justReturn([
            'client_id' => 'client-id',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
        ]);
        Functions\stubs([
            'home_url' => static fn() => 'https://example.com',
            'wp_generate_password' => static fn() => str_repeat('a', 32),
        ]);

        try {
            $this->plugin->initiate_login();
            $this->fail('Expected an authorization redirect.');
        } catch (RuntimeException $redirect) {
            $this->assertStringStartsWith('https://idp.example.com/authorize?', $redirect->getMessage());
        }

        $stateKeys = array_filter(array_keys($this->transients), static fn($key) => str_starts_with((string) $key, 'oidc_state_'));
        $this->assertCount(1, $stateKeys);
        $stored = $this->transients[(string) reset($stateKeys)];
        $this->assertIsArray($stored);
        $this->assertSame(OIDC_State_Binding::hash(str_repeat('a', 32)), $stored['hash']);
        $this->assertSame($generation, $stored['generation']);
        $this->assertTrue(OIDC_State_Binding::is_valid($stored['hash'], str_repeat('a', 32)));
    }

    public static function stateFormats(): array
    {
        return ['legacy scalar hash' => [true], 'bound array' => [false]];
    }

    /** @dataProvider stateFormats */
    public function testStaleStateAfterResetIsRejectedBeforeWrites(bool $legacyScalar): void
    {
        $this->startFlow(1);
        if (!$legacyScalar) {
            $this->transients['oidc_state_state-1'] = [
                'hash' => OIDC_State_Binding::hash('cookie-1'),
                'generation' => '0',
            ];
        }
        // Simulate an identity reset completing after the state was issued.
        $this->guardDb->generation = 'abcdef0123456789abcdef0123456789';

        $this->prepareUserinfoStage();
        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->expects($this->never())->method('get_or_create_user');
        $tokenManager = $this->createMock(OIDC_Token_Manager::class);
        $tokenManager->expects($this->never())->method('store_tokens');
        $this->setPluginProperty('user_handler', $userHandler);
        $this->setPluginProperty('token_manager', $tokenManager);

        $this->assertRedirectError('session_expired');
        $this->assertSame([], $this->guardDb->liveWriters, 'Stale writer row must be cleaned up.');
    }

    public function testBusyWriterRejectionPreventsUserAndTokenWrites(): void
    {
        $this->startFlow(1);
        $this->transients['oidc_state_state-1'] = [
            'hash' => OIDC_State_Binding::hash('cookie-1'),
            'generation' => '0',
        ];
        $this->guardDb->failWriterInsert = true;

        $this->prepareUserinfoStage();
        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->expects($this->never())->method('get_or_create_user');
        $tokenManager = $this->createMock(OIDC_Token_Manager::class);
        $tokenManager->expects($this->never())->method('store_tokens');
        $this->setPluginProperty('user_handler', $userHandler);
        $this->setPluginProperty('token_manager', $tokenManager);

        $this->assertRedirectError('session_expired');
        $this->assertSame([], $this->guardDb->liveWriters);
    }

    public function testExpiredWriterAfterRememberFilterCannotCommitLogin(): void
    {
        $this->startFlow(1);
        $this->prepareUserinfoStage();
        $handler = $this->createMock(OIDC_User_Handler::class);
        $handler->expects($this->once())->method('get_or_create_user')->willReturn(new WP_User(42, 'alice'));
        $this->setPluginProperty('user_handler', $handler);
        $manager = $this->createMock(OIDC_Token_Manager::class);
        $manager->expects($this->never())->method('store_tokens');
        $this->setPluginProperty('token_manager', $manager);
        $refresh = $this->createMock(OIDC_Token_Refresh::class);
        $refresh->expects($this->never())->method('acquire_session_lock');
        $this->setPluginProperty('token_refresh', $refresh);
        Functions\expect('wp_set_auth_cookie')->never();
        \Brain\Monkey\Filters\expectApplied('secure_oidc_login_remember_user')->once()
            ->andReturnUsing(function ($remember) {
                $this->assertCount(1, $this->guardDb->liveWriters);
                $this->guardDb->liveWriters = [];
                $this->guardDb->generation = 'new-generation';
                return $remember;
            });

        $this->assertRedirectError('session_expired');
        $this->assertSame([], $this->guardDb->liveWriters);
    }

    public function testLostWriterAfterRememberFilterRollsBackNewSubjectByMidBeforeRelease(): void
    {
        $this->startFlow(1);
        $this->prepareUserinfoStage();
        $handler = $this->createMock(OIDC_User_Handler::class);
        $handler->expects($this->once())->method('get_or_create_user')
            ->willReturnCallback(function ($claims, $info, $writerArg = null, &$mid = null) {
                $this->assertSame($this->getSampleClaims()['sub'], $claims['sub']);
                $this->assertSame($this->getSampleUserInfo(), $info);
                $this->assertIsString($writerArg);
                $this->assertNotSame('', $writerArg);
                $this->assertArrayHasKey('oidc_reset_writer_' . $writerArg, $this->guardDb->liveWriters);
                $this->assertNull($mid);
                $mid = 777;
                return new WP_User(42, 'alice');
            });
        $this->setPluginProperty('user_handler', $handler);
        $manager = $this->createMock(OIDC_Token_Manager::class);
        $manager->expects($this->never())->method('store_tokens');
        $this->setPluginProperty('token_manager', $manager);

        \Brain\Monkey\Filters\expectApplied('secure_oidc_login_remember_user')->once()
            ->andReturnUsing(function ($remember) {
                $this->guardDb->liveWriters = [];
                $this->guardDb->generation = 'new-generation';
                return $remember;
            });

        Functions\expect('delete_metadata_by_mid')->once()->with('user', 777)
            ->andReturnUsing(function ($type, $mid) {
                $this->assertFalse($this->guardDb->writerReleased, 'Subject rollback must run before end_write().');
                return true;
            });
        Functions\expect('delete_user_meta')->never();
        Functions\expect('delete_metadata')->never();
        Functions\expect('wp_set_auth_cookie')->never();

        $this->assertRedirectError('session_expired');
        $this->assertTrue($this->guardDb->writerReleased);
    }

    public function testLostWriterAfterRememberFilterDoesNotDeletePreExistingLinkWhenMidNull(): void
    {
        $this->startFlow(1);
        $this->prepareUserinfoStage();
        $handler = $this->createMock(OIDC_User_Handler::class);
        $handler->expects($this->once())->method('get_or_create_user')
            ->willReturnCallback(function ($claims, $info, $writerArg = null, &$mid = null) {
                $this->assertIsString($writerArg);
                $this->assertNull($mid);
                return new WP_User(42, 'alice');
            });
        $this->setPluginProperty('user_handler', $handler);
        $manager = $this->createMock(OIDC_Token_Manager::class);
        $manager->expects($this->never())->method('store_tokens');
        $this->setPluginProperty('token_manager', $manager);

        \Brain\Monkey\Filters\expectApplied('secure_oidc_login_remember_user')->once()
            ->andReturnUsing(function ($remember) {
                $this->guardDb->liveWriters = [];
                return $remember;
            });

        Functions\expect('delete_metadata_by_mid')->never();
        Functions\expect('delete_user_meta')->never();
        Functions\expect('delete_metadata')->never();
        Functions\expect('wp_delete_user')->never();

        $this->assertRedirectError('session_expired');
        $this->assertTrue($this->guardDb->writerReleased);
    }

    public function testLostWriterDuringSessionCreationRollsBackNewSubjectMid(): void
    {
        $this->startFlow(1);
        $this->prepareUserinfoStage();
        $handler = $this->createMock(OIDC_User_Handler::class);
        $handler->expects($this->once())->method('get_or_create_user')
            ->willReturnCallback(function ($claims, $info, $writerArg = null, &$mid = null) {
                $this->assertIsString($writerArg);
                $mid = 888;
                return new WP_User(42, 'alice');
            });
        $this->setPluginProperty('user_handler', $handler);
        $manager = $this->createMock(OIDC_Token_Manager::class);
        $rolledBack = [];
        $manager->expects($this->once())->method('store_tokens')->willReturnCallback(function ($userId, $tokens, &$written = null) {
            $written = [
                OIDC_Token_Manager::META_ACCESS_TOKEN => 'receipt-access-ciphertext',
                OIDC_Token_Manager::META_ID_TOKEN => 'receipt-id-ciphertext',
            ];
            $this->guardDb->liveWriters = [];
            return true;
        });
        $this->setPluginProperty('token_manager', $manager);
        $refresh = $this->createMock(OIDC_Token_Refresh::class);
        $refresh->expects($this->once())->method('acquire_session_lock')->with(42)->willReturn('session-owner');
        $refresh->expects($this->once())->method('release_session_lock')->with(42, 'session-owner')
            ->willReturnCallback(function () use (&$rolledBack) {
                $this->assertSame([
                    OIDC_Token_Manager::META_ACCESS_TOKEN => 'receipt-access-ciphertext',
                    OIDC_Token_Manager::META_ID_TOKEN => 'receipt-id-ciphertext',
                ], $rolledBack, 'Written token receipts rolled back before releasing session lock');
                $this->assertFalse($this->guardDb->writerReleased, 'Session lock released before writer end_write');
            });
        $this->setPluginProperty('token_refresh', $refresh);

        // Alias overrides the stub installed by prepareUserinfoStage(), which would shadow expect().
        Functions\when('delete_user_meta')->alias(function ($userId, $key, $value = null) use (&$rolledBack) {
            $this->assertSame(42, $userId);
            $this->assertNotNull($value, 'Rollback must pass exact written value, not broad key deletion');
            $rolledBack[$key] = $value;
            return true;
        });
        Functions\expect('delete_metadata_by_mid')->once()->with('user', 888)
            ->andReturnUsing(function () {
                $this->assertFalse($this->guardDb->writerReleased, 'Subject rollback must run before end_write().');
                return true;
            });
        Functions\expect('wp_set_auth_cookie')->never();

        $this->assertRedirectError('session_expired');
        $this->assertTrue($this->guardDb->writerReleased);
    }

    public function testExpiredProvisioningMapsSessionExpiredAndRollsBackNewSubjectMid(): void
    {
        $this->startFlow(1);
        $this->prepareUserinfoStage();
        $handler = $this->createMock(OIDC_User_Handler::class);
        $handler->expects($this->once())->method('get_or_create_user')
            ->willReturnCallback(function ($claims, $info, $writerArg = null, &$mid = null) {
                $this->assertIsString($writerArg);
                $this->assertArrayHasKey('oidc_reset_writer_' . $writerArg, $this->guardDb->liveWriters);
                $mid = 999;
                return new WP_Error('session_expired', 'Identity reset in progress');
            });
        $this->setPluginProperty('user_handler', $handler);
        $manager = $this->createMock(OIDC_Token_Manager::class);
        $manager->expects($this->never())->method('store_tokens');
        $this->setPluginProperty('token_manager', $manager);

        Functions\expect('delete_metadata_by_mid')->once()->with('user', 999)
            ->andReturnUsing(function () {
                $this->assertFalse($this->guardDb->writerReleased, 'Subject rollback must run before end_write().');
                return true;
            });
        Functions\expect('delete_user_meta')->never();
        Functions\expect('wp_set_auth_cookie')->never();

        $this->assertRedirectError('session_expired');
        $this->assertTrue($this->guardDb->writerReleased);
        $this->assertSame([], $this->guardDb->liveWriters);
    }

    public function testSuccessfulLoginHoldsWriterThroughCookieAndReleasesBeforeRedirect(): void
    {
        $this->startFlow(1);
        $this->transients['oidc_state_state-1'] = [
            'hash' => OIDC_State_Binding::hash('cookie-1'),
            'generation' => '0',
        ];
        $this->prepareUserinfoStage();

        $user = new WP_User(42, 'oidcuser');
        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->expects($this->once())->method('get_or_create_user')->willReturnCallback(function () use ($user) {
            $this->assertCount(1, $this->guardDb->liveWriters, 'Writer must be held during linking.');
            return $user;
        });
        $tokenManager = $this->createMock(OIDC_Token_Manager::class);
        $tokenManager->expects($this->once())->method('store_tokens')->willReturnCallback(function ($userId, $tokens, &$written = null) {
            $this->assertCount(1, $this->guardDb->liveWriters, 'Writer must be held during token storage.');
            $written = [
                OIDC_Token_Manager::META_ACCESS_TOKEN => 'success-access-ciphertext',
            ];
            return true;
        });
        $tokenRefresh = $this->createMock(OIDC_Token_Refresh::class);
        $tokenRefresh->expects($this->once())->method('acquire_session_lock')->with(42)->willReturn('session-owner');
        $tokenRefresh->expects($this->once())->method('release_session_lock')->with(42, 'session-owner');

        $this->setPluginProperty('user_handler', $userHandler);
        $this->setPluginProperty('token_manager', $tokenManager);
        $this->setPluginProperty('token_refresh', $tokenRefresh);

        Functions\when('wp_set_auth_cookie')->alias(function () {
            $this->assertCount(1, $this->guardDb->liveWriters, 'Writer must be held through auth cookie creation.');
        });
        Functions\when('wp_redirect')->alias(function ($url) {
            $this->assertSame([], $this->guardDb->liveWriters, 'Writer must be released before redirect.');
            throw new RuntimeException((string) $url);
        });

        try {
            $this->plugin->handle_callback();
            $this->fail('Expected a success redirect.');
        } catch (RuntimeException $redirect) {
            $this->assertSame('https://example.com/wp-admin/', $redirect->getMessage());
        }
        $this->assertSame([], $this->guardDb->liveWriters);
    }

    public function testFailedProvisioningReleasesWriterBeforeErrorRedirect(): void
    {
        $this->startFlow(1);
        $this->prepareUserinfoStage();

        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->expects($this->once())->method('get_or_create_user')
            ->willReturnCallback(function () {
                $this->assertCount(1, $this->guardDb->liveWriters);
                return new WP_Error('provisioning_denied', 'Denied');
            });
        $tokenManager = $this->createMock(OIDC_Token_Manager::class);
        $tokenManager->expects($this->never())->method('store_tokens');
        $tokenRefresh = $this->createMock(OIDC_Token_Refresh::class);
        $tokenRefresh->expects($this->never())->method('acquire_session_lock');

        $this->setPluginProperty('user_handler', $userHandler);
        $this->setPluginProperty('token_manager', $tokenManager);
        $this->setPluginProperty('token_refresh', $tokenRefresh);

        Functions\when('wp_redirect')->alias(function ($url) {
            $this->assertSame([], $this->guardDb->liveWriters, 'Writer must be released before handle_error redirect.');
            throw new RuntimeException((string) $url);
        });

        $this->assertRedirectError('user_provisioning_failed');
        $this->assertSame([], $this->guardDb->liveWriters);
    }

    private function prepareUserinfoStage(): void
    {
        $claims = $this->getSampleClaims();
        $tokens = $this->getSampleTokenResponse();
        $client = $this->createMock(OIDC_Client::class);
        $client->method('exchange_code')->willReturn($tokens);
        $client->method('validate_id_token')->willReturn($claims);
        $client->method('validate_acr_claim')->willReturn(true);
        $client->method('validate_auth_time')->willReturn(true);
        $client->method('get_userinfo')->willReturn($this->getSampleUserInfo());
        $this->setPluginProperty('client', $client);

        Functions\stubs([
            'do_action' => static fn() => null,
            'wp_set_current_user' => static fn() => null,
            'wp_set_auth_cookie' => static function ($user_id) {
                do_action('set_auth_cookie', 'cookie-value', time() + 3600, time() + 3600, $user_id, 'auth', 'callback-test-token');
            },
            'delete_user_meta' => static fn() => true,
            'admin_url' => static fn() => 'https://example.com/wp-admin/',
            'wp_validate_redirect' => static fn($url, $fallback = '') => $url ?: $fallback,
        ]);
    }

    private function setPluginProperty(string $name, mixed $value): void
    {
        (new ReflectionClass($this->plugin))->getProperty($name)->setValue($this->plugin, $value);
    }

    private function startFlow(int $number): void
    {
        $state = "state-$number";
        $cookie = "cookie-$number";
        $this->transients['oidc_state_' . $state] = OIDC_State_Binding::hash($cookie);
        $this->transients['oidc_nonce_' . $state] = "nonce-$number";
        $this->transients['oidc_code_verifier_' . $state] = 'verifier';
        $_GET = ['state' => $state, 'code' => 'bad-code'];
        $_COOKIE[Secure_OIDC_Login::STATE_COOKIE_HOST] = $cookie;
    }

    private function expectRejectedExchanges(int $count): void
    {
        $client = $this->createMock(OIDC_Client::class);
        $client->expects($this->exactly($count))->method('exchange_code')
            ->with('bad-code', 'verifier')->willReturn(new WP_Error('invalid_grant', 'Invalid code'));
        (new ReflectionClass($this->plugin))->getProperty('client')->setValue($this->plugin, $client);
    }

    private function assertRedirectError(string $error): void
    {
        try {
            $this->plugin->handle_callback();
            $this->fail('Expected a login redirect.');
        } catch (RuntimeException $redirect) {
            $this->assertSame('https://example.com/wp-login.php?oidc_error=' . $error, $redirect->getMessage());
        }
    }
}

/**
 * Minimal $wpdb stand-in implementing OIDC_Reset_Guard's SQL contract.
 *
 * Tracks writer option rows so tests can observe when the guard holds and
 * releases a writer slot without mocking static methods.
 */
class CallbackResetGuardWpdb
{
    public string $options = 'wp_options';
    public ?string $generation = '0';
    public bool $failWriterInsert = false;
    public bool $writerReleased = false;
    public array $liveWriters = [];
    private array $args = [];

    public function prepare(string $query, ...$args): string
    {
        $this->args = $args;
        return $query;
    }

    public function get_var(string $query): ?string
    {
        if (in_array('oidc_reset_generation', $this->args, true)) {
            return $this->generation;
        }
        return '0';
    }

    public function query(string $query): int|false
    {
        if (str_starts_with($query, 'UPDATE')) {
            return isset($this->liveWriters[$this->args[1]]) ? 1 : 0;
        }
        if (str_starts_with($query, 'INSERT IGNORE')) {
            if ($this->failWriterInsert) {
                return 0;
            }
            $name = (string) $this->args[0];
            $this->liveWriters[$name] = true;
            return 1;
        }
        if (str_starts_with($query, 'DELETE')) {
            $name = (string) $this->args[0];
            if (str_starts_with($name, 'oidc_reset_writer_')) {
                $this->writerReleased = true;
            }
            unset($this->liveWriters[$name]);
            return 1;
        }
        return 1;
    }
}
