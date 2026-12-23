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
