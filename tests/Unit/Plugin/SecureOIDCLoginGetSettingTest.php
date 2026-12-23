<?php
/**
 * Tests for Secure_OIDC_Login::get_setting() method.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use Brain\Monkey\Filters;
use SecureOIDCLogin\Tests\OIDCTestCase;
use Secure_OIDC_Login;

/**
 * Tests for the get_setting() static method.
 *
 * @covers Secure_OIDC_Login::get_setting
 * @covers Secure_OIDC_Login::get_bool_setting
 */
class SecureOIDCLoginGetSettingTest extends OIDCTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        putenv('SECURE_OIDC_TEST_BOOL');
    }

    protected function tearDown(): void
    {
        putenv('SECURE_OIDC_TEST_BOOL');
        parent::tearDown();
    }

    /**
     * Test that get_setting returns the database value directly.
     */
    public function testGetSettingReturnsDatabaseValue(): void
    {
        $options = [
            'client_id'     => 'my-client-id',
            'client_secret' => 'my-client-secret',
            'issuer'        => 'https://idp.example.com',
        ];

        $this->assertSame('my-client-id', Secure_OIDC_Login::get_setting('client_id', $options));
        $this->assertSame('my-client-secret', Secure_OIDC_Login::get_setting('client_secret', $options));
        $this->assertSame('https://idp.example.com', Secure_OIDC_Login::get_setting('issuer', $options));
    }

    /**
     * Test that get_setting returns empty string for missing keys.
     */
    public function testGetSettingReturnsEmptyStringForMissingKey(): void
    {
        $this->assertSame('', Secure_OIDC_Login::get_setting('nonexistent', []));
    }

    /**
     * Test recognized environment booleans override stored values.
     */
    public function testGetBoolSettingEnvironmentOverridesStoredValue(): void
    {
        putenv('SECURE_OIDC_TEST_BOOL=true');
        $this->assertTrue(Secure_OIDC_Login::get_bool_setting('test_bool', ['test_bool' => false]));

        putenv('SECURE_OIDC_TEST_BOOL=false');
        $this->assertFalse(Secure_OIDC_Login::get_bool_setting('test_bool', ['test_bool' => true], true));
    }

    /**
     * Test stored booleans and defaults when the environment is unset.
     */
    public function testGetBoolSettingUsesStoredValueThenDefaultWhenEnvironmentIsUnset(): void
    {
        $this->assertTrue(Secure_OIDC_Login::get_bool_setting('test_bool', ['test_bool' => true]));
        $this->assertFalse(Secure_OIDC_Login::get_bool_setting('test_bool', ['test_bool' => false], true));
        $this->assertFalse(Secure_OIDC_Login::get_bool_setting('test_bool'));
        $this->assertTrue(Secure_OIDC_Login::get_bool_setting('test_bool', [], true));
    }

    /**
     * Test invalid environment booleans use the same stored/default fallback.
     */
    public function testGetBoolSettingIgnoresInvalidEnvironmentValue(): void
    {
        putenv('SECURE_OIDC_TEST_BOOL=invalid');

        $this->assertTrue(Secure_OIDC_Login::get_bool_setting('test_bool', ['test_bool' => true]));
        $this->assertFalse(Secure_OIDC_Login::get_bool_setting('test_bool', ['test_bool' => false], true));
        $this->assertTrue(Secure_OIDC_Login::get_bool_setting('test_bool', [], true));
    }

    /**
     * Test that no filter is applied to security-critical settings.
     *
     * This is a regression test to prevent reintroduction of runtime filters
     * on settings that control authentication endpoints, keys, and secrets.
     */
    public function testNoFilterAppliedToSettings(): void
    {
        $security_critical_keys = [
            'client_id',
            'client_secret',
            'token_endpoint',
            'authorization_endpoint',
            'jwks_uri',
            'issuer',
            'userinfo_endpoint',
            'end_session_endpoint',
            'token_endpoint_auth_method',
            'acr_values',
            'allowed_email_domains',
            'require_verified_email',
        ];

        $options = array_fill_keys($security_critical_keys, 'test-value');

        foreach ($security_critical_keys as $key) {
            Secure_OIDC_Login::get_setting($key, $options);
            $this->assertSame(
                0,
                Filters\applied('secure_oidc_login_setting_' . $key),
                "Filter 'secure_oidc_login_setting_{$key}' must not be applied to security-critical setting."
            );
        }
    }
}
