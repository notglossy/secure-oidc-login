<?php
/**
 * Tests for authorization response issuer enforcement.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use Brain\Monkey\Functions;
use OIDC_State_Binding;
use SecureOIDCLogin\Tests\OIDCTestCase;
use Secure_OIDC_Login;

/**
 * @covers Secure_OIDC_Login::handle_callback
 * @covers Secure_OIDC_Login::requires_response_iss
 */
class SecureOIDCLoginCallbackTest extends OIDCTestCase
{
    /**
     * The callback expires real cookies, so run before any test runner output.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     * @dataProvider missingIssuerProvider
     */
    public function testMissingIssUsesCurrentProviderWithoutAnotherSave(
        bool $tagged,
        ?string $override,
        string $expectedError,
        string $storedIssuer = 'https://stored.example.com',
        bool $storedEvidence = false
    ): void {
        $options = [
            'issuer' => $storedIssuer,
            'authorization_response_iss_parameter_supported' => $tagged || !$storedEvidence,
        ];
        if ($tagged) {
            $options['authorization_response_iss_issuer_hash'] = hash('sha256', 'https://override.example.com');
        }
        if ($storedEvidence) {
            $options['authorization_response_iss_stored_issuer_hash'] = hash('sha256', $storedIssuer);
        }
        putenv(null === $override ? 'SECURE_OIDC_ISSUER' : 'SECURE_OIDC_ISSUER=' . $override);

        // An IdP error reaches normal callback handling only if iss is optional.
        $_GET = ['state' => 'flow', 'error' => 'access_denied'];
        $_COOKIE[Secure_OIDC_Login::STATE_COOKIE_HOST] = 'binding';
        Functions\stubs([
            'get_option' => static fn() => $options,
            'get_transient' => static fn($key) => 'oidc_state_flow' === $key ? OIDC_State_Binding::hash('binding') : false,
            'set_transient' => true,
            'delete_transient' => true,
            'wp_salt' => 'test-salt',
            'is_ssl' => true,
            'wp_login_url' => 'https://site.example.com/login',
            'add_query_arg' => static fn($key, $value, $url) => "$url?$key=$value",
            'wp_redirect' => static fn($url) => throw new \RuntimeException($url),
        ]);

        // Keep the expected authentication error out of the child process protocol.
        $log = tmpfile();
        ini_set('error_log', stream_get_meta_data($log)['uri']);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("https://site.example.com/login?oidc_error=$expectedError");
        Secure_OIDC_Login::get_instance()->handle_callback();
    }

    public static function missingIssuerProvider(): iterable
    {
        yield 'legacy provider' => [false, null, 'issuer_mismatch'];
        yield 'legacy environment-only provider' => [false, 'https://override.example.com', 'issuer_mismatch', ''];
        yield 'legacy provider replaced' => [false, 'https://override.example.com', 'idp_error'];
        yield 'discovered override' => [true, 'https://override.example.com', 'issuer_mismatch'];
        yield 'override changed' => [true, 'https://third.example.com', 'idp_error'];
        yield 'override removed' => [true, null, 'idp_error'];
        $stored = 'https://stored.example.com';
        yield 'ordinary save under override' => [false, 'https://override.example.com', 'idp_error', $stored, true];
        yield 'override removed after ordinary save' => [false, null, 'issuer_mismatch', $stored, true];
        yield 'override removed after discovery' => [true, null, 'issuer_mismatch', $stored, true];
        yield 'neither provider active' => [true, 'https://third.example.com', 'idp_error', $stored, true];
    }

    /**
     * The missing_state error redirect emits Cache-Control: no-store before wp_redirect.
     */
    public function testMissingStateRedirectEmitsNoStoreBeforeRedirect(): void
    {
        $_GET = [];
        $_POST = [];
        $headers = [];

        \Patchwork\redefine('headers_sent', static fn(): bool => false);
        \Patchwork\redefine('header', static function (string $header) use (&$headers): void {
            $headers[] = $header;
        });

        Functions\stubs([
            'wp_login_url' => 'https://login.example.test/wp-login.php',
            'add_query_arg' => static fn($key, $value, $url) => "$url?$key=$value",
            'wp_redirect' => static function (string $url) use (&$headers) {
                throw new \RuntimeException($url . '|' . implode(',', $headers));
            },
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage(
            'https://login.example.test/wp-login.php?oidc_error=missing_state|Cache-Control: no-store'
        );
        Secure_OIDC_Login::get_instance()->handle_callback();
    }
}
