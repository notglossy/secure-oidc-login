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

    /** @var list<string> */
    private array $headers = [];

    /** @var list<string>|null */
    private ?array $headersAtRedirect = null;

    /** @var resource */
    private $errorLog;

    private string $priorErrorLog;

    private string|false $priorRateLimitAttempts;

    protected function setUp(): void
    {
        parent::setUp();

        // Keep expected sign-in errors out of PHPUnit's child-process stderr.
        $this->errorLog = tmpfile();
        $this->priorErrorLog = (string) ini_get('error_log');
        ini_set('error_log', stream_get_meta_data($this->errorLog)['uri']);
        $this->priorRateLimitAttempts = getenv('SECURE_OIDC_RATE_LIMIT_ATTEMPTS');
        putenv('SECURE_OIDC_RATE_LIMIT_ATTEMPTS=10');
        $_SERVER['REMOTE_ADDR'] = '192.0.2.42';

        // Intercept response side effects so no real headers or cookies are emitted.
        // Restored by Brain Monkey's tearDown() via Patchwork\restoreAll().
        \Patchwork\redefine('header', function (string $header): void {
            $this->headers[] = $header;
        });
        \Patchwork\redefine('headers_sent', static function (&$filename = null, &$line = null): bool {
            return false;
        });
        \Patchwork\redefine('setcookie', static function (string $name, string $value = '', $options = []): bool {
            return true;
        });

        Functions\stubs([
            'is_ssl' => true,
            'wp_salt' => 'callback-test-salt',
            'wp_generate_password' => static fn($length = 32) => substr(bin2hex(random_bytes(32)), 0, (int) $length),
            'get_option' => static fn() => [],
            'get_transient' => fn($key) => $this->transients[$key] ?? false,
            'set_transient' => function ($key, $value, $expiration = null) {
                $this->transients[$key] = $value;
                return true;
            },
            'delete_transient' => function ($key) {
                unset($this->transients[$key]);
                return true;
            },
            'wp_login_url' => 'https://example.com/wp-login.php',
            'add_query_arg' => static fn($key, $value, $url) => "$url?$key=$value",
            'wp_redirect' => function ($url) {
                $this->headersAtRedirect = $this->headers;
                throw new RuntimeException($url);
            },
        ]);

        $class = new ReflectionClass(Secure_OIDC_Login::class);
        $this->plugin = $class->newInstanceWithoutConstructor();
        $class->getProperty('rate_limiter')->setValue($this->plugin, new OIDC_Rate_Limiter());
    }

    protected function tearDown(): void
    {
        $_GET = [];
        $_COOKIE = [];
        if (false === $this->priorRateLimitAttempts) {
            putenv('SECURE_OIDC_RATE_LIMIT_ATTEMPTS');
        } else {
            putenv('SECURE_OIDC_RATE_LIMIT_ATTEMPTS=' . $this->priorRateLimitAttempts);
        }
        ini_set('error_log', $this->priorErrorLog);
        if (is_resource($this->errorLog)) {
            fclose($this->errorLog);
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

        $this->assertSame('', $this->readErrorLog(), 'Unbound and missing/invalid state rejections must not be logged.');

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

    public function testThrottledInitiationRedirectsWithoutLogging(): void
    {
        $limiter = $this->createMock(OIDC_Rate_Limiter::class);
        $limiter->expects($this->once())->method('is_rate_limited')->with('login')->willReturn(true);
        $limiter->expects($this->never())->method('record_attempt');
        (new ReflectionClass($this->plugin))->getProperty('rate_limiter')->setValue($this->plugin, $limiter);

        $this->assertInitiationRedirect('https://example.com/wp-login.php?oidc_error=rate_limited');
        $this->assertNoStoreBeforeRedirect();
        $this->assertSame('', $this->readErrorLog());
    }

    public function testThrottledCallbackDiscardsOnlyTheConsumedFlow(): void
    {
        $limiter = $this->createMock(OIDC_Rate_Limiter::class);
        $limiter->expects($this->once())->method('is_rate_limited')->with('callback')->willReturn(true);
        $limiter->expects($this->never())->method('record_attempt');
        (new ReflectionClass($this->plugin))->getProperty('rate_limiter')->setValue($this->plugin, $limiter);
        $this->expectRejectedExchanges(0);

        $this->startFlow(1);
        $otherFlow = $this->transients;
        $this->startFlow(2);
        $this->assertRedirectError('rate_limited');
        $this->assertNoStoreBeforeRedirect();
        $this->assertSame(
            '[Secure OIDC Login] Sign-in error [rate_limited] reason=callback_rate_limited',
            $this->stripPhpLogTimestamp($this->readErrorLog())
        );
        $this->assertSame($otherFlow, $this->transients);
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

    public static function unconfiguredSettingsProvider(): array
    {
        return [
            'missing option row' => [false],
            'empty option array' => [[]],
            'client id only' => [['client_id' => 'client-only']],
            'authorization endpoint only' => [['authorization_endpoint' => 'https://idp.example.com/authorize']],
        ];
    }

    #[DataProvider('unconfiguredSettingsProvider')]
    public function testUnconfiguredInitiationRedirectsToLoginInsteadOfWpDie(array|bool $stored): void
    {
        Functions\when('get_option')->justReturn($stored);
        Functions\expect('wp_die')->never();

        $this->assertInitiationRedirect('https://example.com/wp-login.php?oidc_error=not_configured');
        $this->assertNoStoreBeforeRedirect();

        $generic = Secure_OIDC_Login::get_error_message('not_configured');
        $this->assertNotSame('', $generic);
        $this->assertSame(Secure_OIDC_Login::get_error_message('any_unknown_code'), $generic);
        $this->assertSame('', $this->readErrorLog());
    }

    public static function providerConfigurationProvider(): array
    {
        return [
            'stored settings' => [
                [
                    'client_id' => 'stored-client',
                    'authorization_endpoint' => 'https://idp.example.com/authorize',
                ],
                null,
                null,
                'https://idp.example.com/authorize',
                'stored-client',
            ],
            'environment-only provider without option row' => [
                false,
                'env-client',
                'https://env-idp.example.com/authorize',
                'https://env-idp.example.com/authorize',
                'env-client',
            ],
        ];
    }

    #[DataProvider('providerConfigurationProvider')]
    public function testConfiguredInitiationRedirectsToProvider(
        array|bool $stored,
        ?string $envClientId,
        ?string $envEndpoint,
        string $expectedBase,
        string $expectedClientId
    ): void {
        $priorClientId = getenv('SECURE_OIDC_CLIENT_ID');
        $priorEndpoint = getenv('SECURE_OIDC_AUTHORIZATION_ENDPOINT');
        putenv(null === $envClientId ? 'SECURE_OIDC_CLIENT_ID' : 'SECURE_OIDC_CLIENT_ID=' . $envClientId);
        putenv(null === $envEndpoint ? 'SECURE_OIDC_AUTHORIZATION_ENDPOINT' : 'SECURE_OIDC_AUTHORIZATION_ENDPOINT=' . $envEndpoint);
        Functions\when('get_option')->justReturn($stored);
        Functions\when('home_url')->justReturn('https://example.com/');

        try {
            $this->assertInitiationRedirectPrefix($expectedBase, $expectedClientId);
            $this->assertNoStoreBeforeRedirect();
        } finally {
            putenv(false === $priorClientId ? 'SECURE_OIDC_CLIENT_ID' : 'SECURE_OIDC_CLIENT_ID=' . $priorClientId);
            putenv(false === $priorEndpoint ? 'SECURE_OIDC_AUTHORIZATION_ENDPOINT' : 'SECURE_OIDC_AUTHORIZATION_ENDPOINT=' . $priorEndpoint);
        }
    }

    public static function sensitiveCallbackLogProvider(): array
    {
        $payload = "alice.personal@example.com token=hunter2secret\r\nforged-log-line";
        return [
            'provider error description' => [
                'idp_error',
                [
                    'state' => 'state-1',
                    'error' => 'access_denied',
                    'error_description' => $payload,
                ],
                [],
                false,
            ],
            'mismatched response issuer' => [
                'issuer_mismatch',
                [
                    'state' => 'state-1',
                    'iss' => 'https://issuer-' . $payload . '.invalid/',
                    'code' => 'bad-code',
                ],
                ['issuer' => 'https://idp.example.com'],
                false,
            ],
            'token exchange WP_Error message' => [
                'token_exchange_failed',
                [
                    'state' => 'state-1',
                    'code' => 'bad-code',
                ],
                [],
                true,
            ],
        ];
    }

    #[DataProvider('sensitiveCallbackLogProvider')]
    public function testCallbackErrorsLogOnlyControlledCodeWithoutPersonalData(
        string $expectedError,
        array $query,
        array $options,
        bool $exchangeWithSensitiveMessage
    ): void {
        $this->startFlow(1);
        $_GET = $query;
        Functions\when('get_option')->justReturn($options);

        $client = $this->createMock(OIDC_Client::class);
        if ($exchangeWithSensitiveMessage) {
            $client->expects($this->once())->method('exchange_code')->willReturn(
                new WP_Error('invalid_grant', 'Rejected alice.personal@example.com secret=hunter2secret')
            );
        } else {
            $client->expects($this->never())->method('exchange_code');
        }
        (new ReflectionClass($this->plugin))->getProperty('client')->setValue($this->plugin, $client);

        $this->assertRedirectError($expectedError);
        $this->assertNoStoreBeforeRedirect();

        $log = $this->readErrorLog();
        $this->assertStringContainsString('[Secure OIDC Login] Sign-in error [' . $expectedError . '] reason=', $log);
        $this->assertStringNotContainsString(']: ', $log, 'Log entries must carry only the controlled code, not free-text context.');
        foreach (['alice.personal@example.com', 'hunter2secret', 'forged-log-line', 'issuer-'] as $sensitive) {
            $this->assertStringNotContainsString($sensitive, $log);
        }
    }

    public function testIdpErrorRedirectSendsNoStoreBeforeRedirectWithoutLeakingDescription(): void
    {
        $this->startFlow(1);
        $_GET = [
            'state' => 'state-1',
            'error' => 'access_denied',
            'error_description' => 'private-idp-detail alice.personal@example.com',
        ];
        Functions\when('get_option')->justReturn([]);

        $client = $this->createMock(OIDC_Client::class);
        $client->expects($this->never())->method('exchange_code');
        (new ReflectionClass($this->plugin))->getProperty('client')->setValue($this->plugin, $client);

        $this->assertRedirectError('idp_error');
        $this->assertNoStoreBeforeRedirect();

        $log = $this->readErrorLog();
        $this->assertStringContainsString('Sign-in error [idp_error] reason=access_denied', $log);
        $this->assertStringNotContainsString('private-idp-detail', $log);
        $this->assertStringNotContainsString('alice.personal@example.com', $log);
    }

    public function testUserProvisioningFailureLogsNoEmailOrProviderDetail(): void
    {
        $this->startFlow(1);
        $this->stubSuccessfulProtocolMocksUntilUser();

        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->expects($this->once())->method('get_or_create_user')->willReturn(
            new WP_Error('oidc_email_blocked', 'Email personal.user@provisioning.example cannot sign in; trace=private-trace-id')
        );
        (new ReflectionClass($this->plugin))->getProperty('user_handler')->setValue($this->plugin, $userHandler);

        $this->assertRedirectError('user_provisioning_failed');
        $this->assertNoStoreBeforeRedirect();

        $log = $this->readErrorLog();
        $this->assertSame(
            '[Secure OIDC Login] Sign-in error [user_provisioning_failed] reason=unknown',
            $this->stripPhpLogTimestamp($log)
        );
        $this->assertStringNotContainsString('personal.user@provisioning.example', $log);
        $this->assertStringNotContainsString('private-trace-id', $log);
    }

    public static function callbackStageReasonProvider(): array
    {
        $sensitiveData = static fn(mixed $reason): array => ['reason' => $reason];

        return [
            'token expired' => ['token_validation_failed', 'oidc_error', $sensitiveData('token_expired'), 'token_expired'],
            'invalid issuer' => ['token_validation_failed', 'oidc_error', $sensitiveData('invalid_issuer'), 'invalid_issuer'],
            'issuer not configured' => ['token_validation_failed', 'oidc_error', $sensitiveData('missing_configuration'), 'missing_configuration'],
            'invalid audience' => ['token_validation_failed', 'oidc_error', $sensitiveData('invalid_audience'), 'invalid_audience'],
            'missing kid' => ['token_validation_failed', 'oidc_error', $sensitiveData('missing_kid'), 'missing_kid'],
            'token specific code' => ['token_validation_failed', 'missing_nonce', '', 'missing_nonce'],
            'token unlisted reason' => ['token_validation_failed', 'oidc_error', $sensitiveData('token_expired_extra'), 'unknown'],
            'token non-array data' => ['token_validation_failed', 'oidc_error', 'token_expired', 'unknown'],
            'token non-string reason' => ['token_validation_failed', 'oidc_error', $sensitiveData(['token_expired']), 'unknown'],
            'token missing reason key' => ['token_validation_failed', 'oidc_error', [], 'unknown'],
            'token arbitrary WP_Error code' => ['token_validation_failed', 'invalid_grant', $sensitiveData('token_expired'), 'unknown'],
            'creation disabled' => ['user_provisioning_failed', 'oidc_error', $sensitiveData('creation_disabled'), 'creation_disabled'],
            'user insertion failed' => ['user_provisioning_failed', 'oidc_error', $sensitiveData('user_insert_failed'), 'user_insert_failed'],
            'email unverified' => ['user_provisioning_failed', 'oidc_error', $sensitiveData('email_unverified'), 'email_unverified'],
            'account already linked' => ['user_provisioning_failed', 'oidc_account_already_linked', '', 'oidc_account_already_linked'],
            'invalid claim' => ['user_provisioning_failed', 'oidc_invalid_claim', '', 'oidc_invalid_claim'],
            'user unlisted reason' => ['user_provisioning_failed', 'oidc_error', $sensitiveData('personal.user@example.com'), 'unknown'],
            'user malformed data' => ['user_provisioning_failed', 'oidc_error', ['reason' => 42], 'unknown'],
            'acr missing' => ['acr_failed', 'oidc_acr_missing', '', 'oidc_acr_missing'],
            'acr mismatch' => ['acr_failed', 'oidc_acr_mismatch', '', 'oidc_acr_mismatch'],
            'auth time missing' => ['auth_time_failed', 'oidc_auth_time_missing', '', 'oidc_auth_time_missing'],
            'auth time exceeded' => ['auth_time_failed', 'oidc_auth_time_exceeded', '', 'oidc_auth_time_exceeded'],
            'acr arbitrary code' => ['acr_failed', 'acr_failed', $sensitiveData('oidc_acr_missing'), 'unknown'],
            'auth time malformed data' => ['auth_time_failed', 'oidc_error', 'oidc_auth_time_missing', 'unknown'],
        ];
    }

    #[DataProvider('callbackStageReasonProvider')]
    public function testStageErrorsLogAllowlistedReasonWithoutSensitiveData(
        string $stage,
        string $errorCode,
        mixed $errorData,
        string $expectedReason
    ): void {
        $this->startFlow(1);
        $this->stubStageFailure($stage, new WP_Error(
            $errorCode,
            'Rejected alice.personal@example.com token=hunter2secret',
            $errorData
        ));

        $this->assertRedirectError($stage);
        $this->assertNoStoreBeforeRedirect();

        $log = $this->stripPhpLogTimestamp($this->readErrorLog());
        $this->assertSame("[Secure OIDC Login] Sign-in error [$stage] reason=$expectedReason", $log);
        $this->assertStringNotContainsString('alice.personal@example.com', $log);
        $this->assertStringNotContainsString('hunter2secret', $log);
    }

    public static function idpErrorReasonProvider(): array
    {
        return [
            'access denied' => ['access_denied', 'access_denied'],
            'invalid scope' => ['invalid_scope', 'invalid_scope'],
            'login required' => ['login_required', 'login_required'],
            'consent required' => ['consent_required', 'consent_required'],
            'interaction required' => ['interaction_required', 'interaction_required'],
            'account selection required' => ['account_selection_required', 'account_selection_required'],
            'unlisted code' => ['unlisted_alice.personal@example.com', 'unknown_error'],
            'array code' => [['access_denied'], 'unknown_error'],
            'empty array code' => [[], 'unknown_error'],
            'empty string code' => ['', 'unknown_error'],
        ];
    }

    #[DataProvider('idpErrorReasonProvider')]
    public function testIdpErrorLogsOnlyAllowlistedOauthCode(mixed $providerError, string $expectedReason): void
    {
        $this->startFlow(1);
        $_GET = [
            'state' => 'state-1',
            'code' => 'bad-code',
            'error' => $providerError,
            'error_description' => 'private-idp-detail alice.personal@example.com token=hunter2secret',
        ];
        Functions\when('get_option')->justReturn([]);

        $client = $this->createMock(OIDC_Client::class);
        $client->expects($this->never())->method('exchange_code');
        (new ReflectionClass($this->plugin))->getProperty('client')->setValue($this->plugin, $client);

        // Generic URL carries only the controlled stage code, never the reason or IdP text.
        $this->assertRedirectError('idp_error');
        $this->assertNoStoreBeforeRedirect();

        $log = $this->stripPhpLogTimestamp($this->readErrorLog());
        $this->assertSame("[Secure OIDC Login] Sign-in error [idp_error] reason=$expectedReason", $log);
        foreach (['private-idp-detail', 'alice.personal@example.com', 'hunter2secret'] as $sensitive) {
            $this->assertStringNotContainsString($sensitive, $log);
        }
        if ('unknown_error' === $expectedReason && is_string($providerError) && '' !== $providerError) {
            $this->assertStringNotContainsString($providerError, $log);
        }
    }

    private function stubStageFailure(string $stage, WP_Error $failure): void
    {
        $reflection = new ReflectionClass($this->plugin);
        if ('user_provisioning_failed' === $stage) {
            $this->stubSuccessfulProtocolMocksUntilUser();
            $userHandler = $this->createMock(OIDC_User_Handler::class);
            $userHandler->expects($this->once())->method('get_or_create_user')->willReturn($failure);
            $reflection->getProperty('user_handler')->setValue($this->plugin, $userHandler);
            return;
        }

        $client = $this->createMock(OIDC_Client::class);
        $client->method('exchange_code')->willReturn([
            'access_token' => 'access-token',
            'id_token' => 'id-token',
            'expires_in' => 3600,
        ]);
        $client->method('validate_id_token')->willReturn(
            'token_validation_failed' === $stage ? $failure : ['sub' => 'subject-1']
        );
        if ('acr_failed' === $stage) {
            $client->expects($this->once())->method('validate_acr_claim')->willReturn($failure);
        } elseif ('auth_time_failed' === $stage) {
            $client->method('validate_acr_claim')->willReturn(true);
            $client->expects($this->once())->method('validate_auth_time')->willReturn($failure);
        }
        $reflection->getProperty('client')->setValue($this->plugin, $client);
    }

    public static function sessionLockFailureProvider(): array
    {
        return [
            'busy per-user lock' => [array_fill(0, 12, 0), 'session_lock_busy', null],
            'failed lock insert' => [[false], 'unknown', 'Session lock insert failed'],
            'failed lock takeover' => [[0, false], 'unknown', 'Session lock takeover failed'],
            'missing database' => [[], 'unknown', null],
        ];
    }

    #[DataProvider('sessionLockFailureProvider')]
    public function testSessionLockFailureKeepsGenericRedirectAndLogsOnlyFixedDiagnostics(
        array $queryResults,
        string $reason,
        ?string $databaseDiagnostic
    ): void {
        $this->startFlow(1);
        $this->stubSuccessfulProtocolMocksUntilUser();
        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->method('get_or_create_user')->willReturn(new \WP_User(42, 'private-user'));
        $manager = $this->createMock(OIDC_Token_Manager::class);
        $manager->expects($this->never())->method('store_tokens');
        $reflection = new ReflectionClass($this->plugin);
        $reflection->getProperty('user_handler')->setValue($this->plugin, $userHandler);
        $reflection->getProperty('token_manager')->setValue($this->plugin, $manager);
        $reflection->getProperty('token_refresh')->setValue(
            $this->plugin,
            new OIDC_Token_Refresh($reflection->getProperty('client')->getValue($this->plugin), $manager)
        );
        Functions\expect('wp_set_auth_cookie')->never();

        $database = null;
        if ([] !== $queryResults) {
            $database = $this->createMock(\wpdb::class);
            $database->last_error = 'private database detail';
            $database->method('prepare')->willReturn('prepared lock query');
            $database->method('query')->willReturn(...$queryResults);
        }
        $GLOBALS['wpdb'] = $database;

        $this->assertRedirectError('rate_limited');
        $this->assertNoStoreBeforeRedirect();
        $this->assertSame(
            'Too many login attempts. Please try again later.',
            Secure_OIDC_Login::get_error_message('rate_limited')
        );
        $expectedLog = [];
        if (null !== $databaseDiagnostic) {
            $expectedLog[] = '[Secure OIDC Login] ' . $databaseDiagnostic;
        }
        $expectedLog[] = "[Secure OIDC Login] Sign-in error [rate_limited] reason=$reason";
        $this->assertSame(
            $expectedLog,
            array_map($this->stripPhpLogTimestamp(...), explode("\n", trim($this->readErrorLog())))
        );
    }

    public function testNormalCallbackSuccessRedirectsToAdminWithoutErrorLog(): void
    {
        Functions\when('get_option')->justReturn(['client_id' => 'client-id']);
        $this->startFlow(1);
        $this->stubSuccessfulProtocolMocksUntilUser();

        $user = new \WP_User(42, 'johndoe');
        $userHandler = $this->createMock(OIDC_User_Handler::class);
        $userHandler->expects($this->once())->method('get_or_create_user')->willReturn($user);
        (new ReflectionClass($this->plugin))->getProperty('user_handler')->setValue($this->plugin, $userHandler);

        $manager = $this->createMock(OIDC_Token_Manager::class);
        $manager->expects($this->once())->method('store_tokens')->with(42, $this->callback(
            static fn(array $tokens): bool => isset($tokens['access_token'], $tokens['id_token']) && !isset($tokens['refresh_token'])
        ))->willReturn(true);
        $refresh = $this->createMock(OIDC_Token_Refresh::class);
        $refresh->expects($this->once())->method('acquire_session_lock')->with(42)->willReturn('session-owner');
        $refresh->expects($this->once())->method('release_session_lock')->with(42, 'session-owner');

        $reflection = new ReflectionClass($this->plugin);
        $reflection->getProperty('token_manager')->setValue($this->plugin, $manager);
        $reflection->getProperty('token_refresh')->setValue($this->plugin, $refresh);

        Functions\when('delete_user_meta')->justReturn(true);
        Functions\when('wp_set_current_user')->justReturn(null);
        Functions\when('wp_set_auth_cookie')->justReturn(null);
        Functions\when('admin_url')->justReturn('https://example.com/wp-admin/');
        Functions\when('wp_validate_redirect')->alias(static fn($requested, $fallback) => $requested ?: $fallback);

        try {
            $this->plugin->handle_callback();
            $this->fail('Expected a success redirect.');
        } catch (RuntimeException $redirect) {
            $this->assertSame('https://example.com/wp-admin/', $redirect->getMessage());
        }

        $this->assertNoStoreBeforeRedirect();
        $this->assertSame('', $this->readErrorLog());
        $this->assertArrayNotHasKey('oidc_state_state-1', $this->transients);
        $this->assertArrayNotHasKey('oidc_nonce_state-1', $this->transients);
    }

    private function assertNoStoreBeforeRedirect(): void
    {
        $this->assertNotNull($this->headersAtRedirect, 'Expected wp_redirect() to be reached.');
        $this->assertContains(
            'Cache-Control: no-store',
            $this->headersAtRedirect,
            'Cache-Control: no-store must be sent before wp_redirect().'
        );
    }

    private function stubSuccessfulProtocolMocksUntilUser(): void
    {
        $client = $this->createMock(OIDC_Client::class);
        $client->expects($this->once())->method('exchange_code')->with('bad-code', 'verifier')->willReturn([
            'access_token' => 'access-token',
            'id_token' => 'id-token',
            'expires_in' => 3600,
        ]);
        $client->expects($this->once())->method('validate_id_token')->willReturn(['sub' => 'subject-1']);
        $client->expects($this->once())->method('validate_acr_claim')->willReturn(true);
        $client->expects($this->once())->method('validate_auth_time')->willReturn(true);
        $client->expects($this->once())->method('get_userinfo')->willReturn(['sub' => 'subject-1']);
        (new ReflectionClass($this->plugin))->getProperty('client')->setValue($this->plugin, $client);
    }

    private function assertInitiationRedirect(string $expectedUrl): void
    {
        try {
            $this->plugin->initiate_login();
            $this->fail('Expected an initiation redirect.');
        } catch (RuntimeException $redirect) {
            $this->assertSame($expectedUrl, $redirect->getMessage());
        }
    }

    private function assertInitiationRedirectPrefix(string $expectedBase, string $expectedClientId): void
    {
        try {
            $this->plugin->initiate_login();
            $this->fail('Expected an initiation redirect.');
        } catch (RuntimeException $redirect) {
            $url = $redirect->getMessage();
            $this->assertStringStartsWith($expectedBase . '?', $url);
            parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
            $this->assertSame('code', $params['response_type'] ?? null);
            $this->assertSame($expectedClientId, $params['client_id'] ?? null);
            $this->assertSame('S256', $params['code_challenge_method'] ?? null);
        }
    }

    private function readErrorLog(): string
    {
        rewind($this->errorLog);
        return (string) stream_get_contents($this->errorLog);
    }

    private function stripPhpLogTimestamp(string $log): string
    {
        $log = trim($log);
        return preg_replace(
            '/^\[\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2} [^\]\r\n]+\] (?=\[Secure OIDC Login\])/',
            '',
            $log
        ) ?? $log;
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
