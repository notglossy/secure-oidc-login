<?php
/**
 * Tests for OIDC_Admin class.
 *
 * @package SecureOIDCLogin\Tests\Unit\Admin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Admin;

use Brain\Monkey\Functions;
use OIDC_Admin;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;

/**
 * Tests for the OIDC_Admin class.
 *
 * @covers OIDC_Admin
 */
class OIDCAdminTest extends OIDCTestCase
{
    private OIDC_Admin $admin;

    /**
     * Set up test environment.
     */
    protected function setUp(): void
    {
        parent::setUp();

        // Stub WordPress admin functions
        Functions\stubs([
            'add_action' => null,
            'add_options_page' => null,
            'register_setting' => null,
            'add_settings_section' => null,
            'add_settings_field' => null,
            'get_option' => static fn($option, $default = []) => $default,
            'current_user_can' => static fn($cap) => true,
            'wp_verify_nonce' => static fn($nonce, $action) => true,
            'add_settings_error' => null,
            'get_role' => static fn($role) => $role === 'subscriber' ? new \stdClass() : null,
            'home_url' => static fn($path = '') => 'https://example.com' . $path,
            'add_query_arg' => static fn($key, $val, $url = '') => "{$url}?{$key}={$val}",
            'get_admin_page_title' => static fn() => 'OIDC Authentication',
            'settings_fields' => null,
            'do_settings_sections' => null,
            'submit_button' => null,
            'wp_dropdown_roles' => null,
            'plugin_dir_url' => static fn($file) => 'https://example.com/wp-content/plugins/secure-oidc-login/',
            'wp_enqueue_script' => null,
            'wp_localize_script' => null,
            'rest_url' => static fn($path) => 'https://example.com/wp-json/' . $path,
            'wp_create_nonce' => static fn($action) => 'test-nonce',
        ]);

        $this->admin = new OIDC_Admin();
    }

    /**
     * Test constructor registers hooks.
     */
    public function testConstructorRegistersHooks(): void
    {
        // The constructor was called in setUp, so we just verify the object exists
        $this->assertInstanceOf(OIDC_Admin::class, $this->admin);
    }

    /**
     * Test validate_domain_list returns true for empty domains.
     */
    public function testValidateDomainListReturnsTrueForEmptyDomains(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, '');
        $this->assertTrue($result);

        $result = $reflection->invoke($this->admin, '   ');
        $this->assertTrue($result);
    }

    /**
     * Test validate_domain_list returns true for valid single domain.
     */
    public function testValidateDomainListReturnsTrueForValidSingleDomain(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, 'example.com');
        $this->assertTrue($result);
    }

    /**
     * Test validate_domain_list returns true for multiple valid domains.
     */
    public function testValidateDomainListReturnsTrueForMultipleValidDomains(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, 'example.com,test.org,sub.domain.io');
        $this->assertTrue($result);
    }

    /**
     * Test validate_domain_list returns true for wildcard domains.
     */
    public function testValidateDomainListReturnsTrueForWildcardDomains(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, '*.example.com');
        $this->assertTrue($result);

        $result = $reflection->invoke($this->admin, 'example.com,*.test.org');
        $this->assertTrue($result);
    }

    /**
     * Test validate_domain_list returns WP_Error for invalid domain format.
     */
    public function testValidateDomainListReturnsErrorForInvalidFormat(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, 'invalid domain.com');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid domain format', $result->get_error_message());
    }

    /**
     * Test validate_domain_list returns WP_Error for domain starting with hyphen.
     */
    public function testValidateDomainListReturnsErrorForDomainStartingWithHyphen(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, '-example.com');
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test validate_domain_list ignores empty entries.
     */
    public function testValidateDomainListIgnoresEmptyEntries(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, 'example.com,,test.org,');
        $this->assertTrue($result);
    }

    /**
     * Test validate_domain_list handles whitespace.
     */
    public function testValidateDomainListHandlesWhitespace(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'validate_domain_list');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin, ' example.com , test.org ');
        $this->assertTrue($result);
    }

    /**
     * Test get_max_lengths returns array with expected keys.
     */
    public function testGetMaxLengthsReturnsExpectedKeys(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'get_max_lengths');
        $reflection->setAccessible(true);

        $maxLengths = $reflection->invoke($this->admin);

        $this->assertIsArray($maxLengths);
        $this->assertArrayHasKey('client_id', $maxLengths);
        $this->assertArrayHasKey('client_secret', $maxLengths);
        $this->assertArrayHasKey('discovery_url', $maxLengths);
        $this->assertArrayHasKey('authorization_endpoint', $maxLengths);
        $this->assertArrayHasKey('token_endpoint', $maxLengths);
        $this->assertArrayHasKey('allowed_email_domains', $maxLengths);
    }

    /**
     * Test max length values are reasonable.
     */
    public function testMaxLengthValuesAreReasonable(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'get_max_lengths');
        $reflection->setAccessible(true);

        $maxLengths = $reflection->invoke($this->admin);

        // URLs should have generous limits
        $this->assertGreaterThanOrEqual(2048, $maxLengths['discovery_url']);
        $this->assertGreaterThanOrEqual(2048, $maxLengths['authorization_endpoint']);

        // Short fields should have reasonable limits
        $this->assertGreaterThanOrEqual(100, $maxLengths['login_button_text']);
        $this->assertLessThanOrEqual(200, $maxLengths['login_button_text']);

        // All values should be positive integers
        foreach ($maxLengths as $key => $value) {
            $this->assertIsInt($value, "Max length for {$key} should be int");
            $this->assertGreaterThan(0, $value, "Max length for {$key} should be positive");
        }
    }

    /**
     * Test sanitize_settings preserves valid text fields.
     */
    public function testSanitizeSettingsPreservesValidTextFields(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        // Simulate POST data
        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'scope' => 'openid email profile',
            'login_button_text' => 'Sign In with SSO',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('openid email profile', $result['scope']);
        $this->assertSame('Sign In with SSO', $result['login_button_text']);
    }

    /**
     * Test is_unsafe_mode_enabled returns false by default.
     */
    public function testIsUnsafeModeEnabledReturnsFalseByDefault(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'is_unsafe_mode_enabled');
        $reflection->setAccessible(true);

        // Ensure env var is not set
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
        $result = $reflection->invoke($this->admin);
        $this->assertFalse($result);
    }

    /**
     * Test is_unsafe_mode_enabled returns true when explicitly enabled.
     */
    public function testIsUnsafeModeEnabledReturnsTrueWhenSet(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'is_unsafe_mode_enabled');
        $reflection->setAccessible(true);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        $result = $reflection->invoke($this->admin);
        $this->assertTrue($result);

        // Clean up
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test is_unsafe_mode_enabled is case-insensitive.
     */
    public function testIsUnsafeModeEnabledIsCaseInsensitive(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'is_unsafe_mode_enabled');
        $reflection->setAccessible(true);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=TRUE');
        $result = $reflection->invoke($this->admin);
        $this->assertTrue($result);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=True');
        $result = $reflection->invoke($this->admin);
        $this->assertTrue($result);

        // Clean up
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test has_env_credentials returns false when no env vars set.
     */
    public function testHasEnvCredentialsReturnsFalseWhenNotSet(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'has_env_credentials');
        $reflection->setAccessible(true);

        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $result = $reflection->invoke($this->admin);
        $this->assertFalse($result);
    }

    /**
     * Test has_env_credentials returns true when both env vars set.
     */
    public function testHasEnvCredentialsReturnsTrueWhenBothSet(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'has_env_credentials');
        $reflection->setAccessible(true);

        putenv('SECURE_OIDC_CLIENT_ID=test-client-id');
        putenv('SECURE_OIDC_CLIENT_SECRET=test-client-secret');

        $result = $reflection->invoke($this->admin);
        $this->assertTrue($result);

        // Clean up
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');
    }

    /**
     * Test has_env_credentials returns false when only one env var set.
     */
    public function testHasEnvCredentialsReturnsFalseWhenOnlyOneSet(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'has_env_credentials');
        $reflection->setAccessible(true);

        putenv('SECURE_OIDC_CLIENT_ID=test-client-id');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $result = $reflection->invoke($this->admin);
        $this->assertFalse($result);

        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET=test-client-secret');

        $result = $reflection->invoke($this->admin);
        $this->assertFalse($result);

        // Clean up
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');
    }

    /**
     * Test sanitize_settings blocks credentials when unsafe mode disabled.
     */
    public function testSanitizeSettingsBlocksCredentialsWithoutUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        // Ensure unsafe mode is disabled
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'client_id' => 'test-client-id',
            'client_secret' => 'test-client-secret',
        ];

        $result = $this->admin->sanitize_settings($input);

        // Credentials should be empty (blocked)
        $this->assertSame('', $result['client_id']);
        $this->assertSame('', $result['client_secret']);
    }

    /**
     * Test sanitize_settings allows credentials when unsafe mode enabled.
     */
    public function testSanitizeSettingsAllowsCredentialsWithUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        // Enable unsafe mode
        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'client_id' => 'test-client-id',
            'client_secret' => 'test-client-secret',
        ];

        $result = $this->admin->sanitize_settings($input);

        // Credentials should be allowed
        $this->assertSame('test-client-id', $result['client_id']);
        $this->assertSame('test-client-secret', $result['client_secret']);

        // Clean up
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test sanitize_settings clears stored credentials when env vars set.
     */
    public function testSanitizeSettingsClearsDbCredentialsWhenEnvVarsSet(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'old-db-client-id',
            'client_secret' => 'old-db-client-secret',
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        // Set env vars
        putenv('SECURE_OIDC_CLIENT_ID=env-client-id');
        putenv('SECURE_OIDC_CLIENT_SECRET=env-client-secret');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'client_id' => 'submitted-client-id',
            'client_secret' => 'submitted-client-secret',
        ];

        $result = $this->admin->sanitize_settings($input);

        // Database values should be cleared when env vars are set
        $this->assertSame('', $result['client_id']);
        $this->assertSame('', $result['client_secret']);

        // Clean up
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');
    }

    /**
     * Test has_database_credentials returns false when no credentials stored.
     */
    public function testHasDatabaseCredentialsReturnsFalseWhenEmpty(): void
    {
        Functions\when('get_option')->justReturn([]);

        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'has_database_credentials');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin);
        $this->assertFalse($result);
    }

    /**
     * Test has_database_credentials returns true when credentials stored.
     */
    public function testHasDatabaseCredentialsReturnsTrueWhenStored(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'stored-client-id',
            'client_secret' => 'stored-client-secret',
        ]);

        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'has_database_credentials');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->admin);
        $this->assertTrue($result);
    }

    /**
     * Test render_text_field disables client_id when unsafe mode disabled.
     */
    public function testRenderTextFieldDisablesClientIdWithoutUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn(['client_id' => 'test-id']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        // Ensure unsafe mode is disabled
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
        putenv('SECURE_OIDC_CLIENT_ID');

        ob_start();
        $this->admin->render_text_field(['field' => 'client_id', 'required' => true]);
        $output = ob_get_clean();

        $this->assertStringContainsString('disabled', $output);
        $this->assertStringContainsString('SECURE_OIDC_ALLOW_UNSAFE', $output);
    }

    /**
     * Test render_text_field enables client_id when unsafe mode enabled.
     */
    public function testRenderTextFieldEnablesClientIdWithUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn(['client_id' => 'test-id']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        // Enable unsafe mode
        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_ID');

        ob_start();
        $this->admin->render_text_field(['field' => 'client_id', 'required' => true]);
        $output = ob_get_clean();

        $this->assertStringNotContainsString(' disabled', $output);
        $this->assertStringContainsString('Warning:', $output);

        // Clean up
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test render_text_field shows override message when env var set.
     */
    public function testRenderTextFieldShowsEnvVarOverrideMessage(): void
    {
        Functions\when('get_option')->justReturn(['client_id' => 'stored-client-id']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        putenv('SECURE_OIDC_CLIENT_ID=env-client-id');

        ob_start();
        $this->admin->render_text_field(['field' => 'client_id', 'required' => true]);
        $output = ob_get_clean();

        $this->assertStringContainsString('disabled', $output);
        $this->assertStringContainsString('overridden by', $output);
        $this->assertStringContainsString('value="env-client-id"', $output);
        $this->assertStringNotContainsString('value="stored-client-id"', $output);

        putenv('SECURE_OIDC_CLIENT_ID');
    }

    /**
     * Test render_password_field disables client_secret when unsafe mode disabled.
     */
    public function testRenderPasswordFieldDisablesClientSecretWithoutUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn(['client_secret' => 'test-secret']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        // Ensure unsafe mode is disabled
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        ob_start();
        $this->admin->render_password_field(['field' => 'client_secret']);
        $output = ob_get_clean();

        $this->assertStringContainsString('disabled', $output);
        $this->assertStringContainsString('SECURE_OIDC_ALLOW_UNSAFE', $output);
    }

    /**
     * Test render_password_field enables client_secret when unsafe mode enabled.
     */
    public function testRenderPasswordFieldEnablesClientSecretWithUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn(['client_secret' => 'test-secret']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        // Enable unsafe mode
        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        ob_start();
        $this->admin->render_password_field(['field' => 'client_secret']);
        $output = ob_get_clean();

        $this->assertStringNotContainsString(' disabled', $output);
        $this->assertStringContainsString('Warning:', $output);

        // Clean up
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test render_password_field never emits the stored client_secret value into the DOM.
     */
    public function testRenderPasswordFieldDoesNotLeakStoredClientSecret(): void
    {
        Functions\when('get_option')->justReturn(['client_secret' => 'super-secret-value']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        ob_start();
        $this->admin->render_password_field(['field' => 'client_secret']);
        $output = ob_get_clean();

        // The stored value must never appear in the rendered input.
        $this->assertStringNotContainsString('super-secret-value', $output);
        $this->assertStringContainsString('value=""', $output);
        // A placeholder signals that a value is already stored.
        $this->assertStringContainsString('placeholder="', $output);

        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test render_password_field omits placeholder when no client_secret is stored.
     */
    public function testRenderPasswordFieldOmitsPlaceholderWhenNoStoredSecret(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('__')->alias(fn($v, $d) => $v);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        ob_start();
        $this->admin->render_password_field(['field' => 'client_secret']);
        $output = ob_get_clean();

        $this->assertStringContainsString('value=""', $output);
        $this->assertStringNotContainsString('placeholder="', $output);

        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test sanitize_settings preserves existing client_secret when submitted value is empty.
     *
     * The admin form intentionally renders an empty input for client_secret so
     * the stored value is never echoed into the DOM. Saving the form without
     * re-entering the secret must therefore keep the existing value instead
     * of wiping it.
     */
    public function testSanitizeSettingsPreservesClientSecretOnEmptySubmission(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'existing-client-id',
            'client_secret' => 'existing-client-secret',
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'client_id' => 'existing-client-id',
            'client_secret' => '',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('existing-client-secret', $result['client_secret']);

        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test sanitize_settings replaces client_secret when a new non-empty value is submitted.
     */
    public function testSanitizeSettingsReplacesClientSecretOnNonEmptySubmission(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'existing-client-id',
            'client_secret' => 'existing-client-secret',
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'client_id' => 'existing-client-id',
            'client_secret' => 'rotated-client-secret',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('rotated-client-secret', $result['client_secret']);

        putenv('SECURE_OIDC_ALLOW_UNSAFE');
    }

    /**
     * Test sanitize_settings preserves existing credentials when unsafe mode disabled.
     */
    public function testSanitizeSettingsPreservesExistingCredentialsWithoutUnsafeMode(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'existing-client-id',
            'client_secret' => 'existing-client-secret',
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        // Ensure unsafe mode is disabled
        putenv('SECURE_OIDC_ALLOW_UNSAFE');
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_CLIENT_SECRET');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'client_id' => 'new-client-id',
            'client_secret' => 'new-client-secret',
        ];

        $result = $this->admin->sanitize_settings($input);

        // Should preserve existing values, not accept new ones
        $this->assertSame('existing-client-id', $result['client_id']);
        $this->assertSame('existing-client-secret', $result['client_secret']);
    }

    /**
     * Test sanitize_settings handles checkbox fields.
     */
    public function testSanitizeSettingsHandlesCheckboxFields(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'enable_single_logout' => '1',
            'create_users' => '1',
            'require_verified_email' => null,
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertTrue($result['enable_single_logout']);
        $this->assertTrue($result['create_users']);
        $this->assertFalse($result['require_verified_email']);
    }

    /**
     * Test sanitize_settings validates URL fields.
     */
    public function testSanitizeSettingsValidatesUrlFields(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'authorization_endpoint' => 'https://idp.example.com/authorize',
            'token_endpoint' => 'https://idp.example.com/token',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('https://idp.example.com/authorize', $result['authorization_endpoint']);
        $this->assertSame('https://idp.example.com/token', $result['token_endpoint']);
    }

    private const PROVIDER_URLS = [
        'authorization_endpoint', 'token_endpoint', 'userinfo_endpoint',
        'end_session_endpoint', 'jwks_uri', 'issuer',
    ];

    /**
     * @dataProvider endpointPolicyProvider
     */
    public function testProviderUrlsRespectTransportPolicy(?string $override, string $url, bool $accepted): void
    {
        $stored = array_fill_keys(self::PROVIDER_URLS, 'https://previous.example.com');
        Functions\when('get_option')->justReturn($stored);
        $errors = [];
        Functions\when('add_settings_error')->alias(static function ($setting, $code, $message) use (&$errors) {
            $errors[$code] = $message;
        });

        $environment = $this->isolateEndpointEnvironment($override);
        $_POST['_wpnonce'] = 'valid-nonce';
        try {
            $input = array_fill_keys(self::PROVIDER_URLS, $url);
            $input['token_refresh_buffer'] = '450';
            $result = $this->admin->sanitize_settings($input);

            $this->assertSame(450, $result['token_refresh_buffer']);
            $this->assertCount($accepted ? 0 : count(self::PROVIDER_URLS), $errors);
            foreach (self::PROVIDER_URLS as $field) {
                $this->assertSame($accepted ? $url : $stored[$field], $result[$field], $field);
                if (!$accepted) {
                    $message = $errors[$field . '_invalid_url'];
                    $this->assertStringContainsString(ucwords(str_replace('_', ' ', $field)), $message);
                    $this->assertStringContainsString('HTTPS', $message);
                    $this->assertStringNotContainsString('private.example.com', $message);
                }
            }
        } finally {
            unset($_POST['_wpnonce']);
            $this->restoreEndpointEnvironment($environment);
        }
    }

    public static function endpointPolicyProvider(): array
    {
        $http = 'http://private.example.com';
        return [
            'default' => [null, $http, false],
            'disabled' => ['false', $http, false],
            'unrecognized' => ['invalid', $http, false],
            'development' => ['true', $http, true],
            'other protocol in development' => ['true', 'ftp://private.example.com', false],
            'uppercase HTTPS' => [null, 'HTTPS://private.example.com', true],
            'clear previously configured URLs' => [null, '', true],
        ];
    }

    /**
     * @dataProvider providerSwitchCases
     */
    public function testProviderSwitchSavesOnlyAsAGroup(array $changes, ?string $error, bool $overrideSecret = false): void
    {
        $stored = [
            'client_id' => 'old-id',
            'client_secret' => 'old-secret',
            'token_endpoint_auth_method' => 'client_secret_post',
            'id_token_signing_alg_values_supported' => ['RS256'],
            'authorization_response_iss_parameter_supported' => true,
        ];
        $input = [
            'client_id' => 'new-id',
            'client_secret' => 'new-secret',
            'token_endpoint_auth_method' => 'client_secret_basic',
            'id_token_signing_alg_values_supported' => '["ES256"]',
            'authorization_response_iss_parameter_supported' => '0',
            'login_button_text' => 'Continue',
            'token_refresh_buffer' => '450',
        ];
        foreach (self::PROVIDER_URLS as $field) {
            $stored[$field] = "https://old.example.com/$field";
            $input[$field] = "https://new.example.com/$field";
        }
        $stored['authorization_response_iss_issuer_hash'] = hash('sha256', $stored['issuer']);
        Functions\when('get_option')->justReturn($stored);
        $errors = [];
        Functions\when('add_settings_error')->alias(static function ($setting, $code, $message) use (&$errors) {
            $errors[$code] = $message;
        });

        $environment = $this->isolateEndpointEnvironment(null);
        foreach (['SECURE_OIDC_ALLOW_UNSAFE', 'SECURE_OIDC_CLIENT_ID', 'SECURE_OIDC_CLIENT_SECRET'] as $name) {
            $environment[$name] = getenv($name);
            putenv($name);
        }
        putenv('SECURE_OIDC_ALLOW_UNSAFE=true');
        if ($overrideSecret) {
            putenv('SECURE_OIDC_CLIENT_SECRET=environment-secret');
        }
        $_POST['_wpnonce'] = 'valid-nonce';
        try {
            $result = $this->admin->sanitize_settings($changes + $input);

            $this->assertSame('Continue', $result['login_button_text']);
            $this->assertSame(450, $result['token_refresh_buffer']);
            $this->assertSame(null === $error ? [] : [$error], array_keys($errors));
            if (null !== $error) {
                $this->assertStringContainsString('provider URLs, client credentials, token authentication method and discovery metadata', $errors[$error]);
            }
            $expected = null === $error ? $input : $stored;
            foreach (self::PROVIDER_URLS as $field) {
                $this->assertSame($expected[$field], $result[$field], $field);
            }
            $this->assertSame($expected['client_id'], $result['client_id']);
            $this->assertSame($overrideSecret ? '' : $expected['client_secret'], $result['client_secret']);
            $this->assertSame($expected['token_endpoint_auth_method'], $result['token_endpoint_auth_method']);
            $this->assertSame(null === $error ? ['ES256'] : ['RS256'], $result['id_token_signing_alg_values_supported']);
            $this->assertSame(null !== $error, $result['authorization_response_iss_parameter_supported']);
        } finally {
            unset($_POST['_wpnonce']);
            $this->restoreEndpointEnvironment($environment);
        }
    }

    public static function providerSwitchCases(): array
    {
        $http = ['token_endpoint' => 'http://new.example.com/token'];
        return [
            'HTTP token endpoint' => [$http, 'token_endpoint_invalid_url'],
            'environment secret stays cleared' => [$http, 'token_endpoint_invalid_url', true],
            'long issuer' => [['issuer' => 'https://new.example.com/' . str_repeat('a', 512)], 'issuer_too_long'],
            'long client ID' => [['client_id' => str_repeat('a', 256)], 'client_id_too_long'],
            'long secret' => [['client_secret' => str_repeat('a', 513)], 'client_secret_too_long'],
            'valid switch' => [[], null],
        ];
    }

    /**
     * @dataProvider endpointNoticeProvider
     */
    public function testWarningUsesEffectiveProviderUrls(string $field, string $stored, ?string $env, bool $warn): void
    {
        Functions\when('get_option')->justReturn([$field => $stored]);
        Functions\when('get_transient')->justReturn(false);
        $environment = $this->isolateEndpointEnvironment(null === $env ? null : 'true');
        $_GET['page'] = 'secure-oidc-login';
        try {
            if (null !== $env) {
                putenv('SECURE_OIDC_' . strtoupper($field) . '=' . $env);
            }
            ob_start();
            $this->admin->admin_notices();
            $output = (string) ob_get_clean();

            $this->assertSame($warn, str_contains($output, 'do not use HTTPS'));
            $this->assertStringNotContainsString('private.example.com', $output);
            $this->assertStringContainsString('not fully configured', $output);
        } finally {
            unset($_GET['page']);
            $this->restoreEndpointEnvironment($environment);
        }
    }

    public static function endpointNoticeProvider(): iterable
    {
        $http = 'http://private.example.com';
        $https = 'HTTPS://private.example.com';
        foreach (self::PROVIDER_URLS as $field) {
            yield "stored $field" => [$field, $http, null, true];
            yield "environment $field with development override" => [$field, $https, $http, true];
        }
        yield 'HTTPS overrides stored HTTP' => ['issuer', $http, $https, false];
        yield 'optional blank' => ['end_session_endpoint', '', null, false];
    }

    private function isolateEndpointEnvironment(?string $override): array
    {
        $environment = [];
        foreach ([...self::PROVIDER_URLS, 'allow_insecure_discovery'] as $field) {
            $name = 'SECURE_OIDC_' . strtoupper($field);
            $environment[$name] = getenv($name);
            putenv($name);
        }
        if (null !== $override) {
            putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY=' . $override);
        }
        return $environment;
    }

    private function restoreEndpointEnvironment(array $environment): void
    {
        foreach ($environment as $name => $value) {
            putenv(false === $value ? $name : "$name=$value");
        }
    }

    /**
     * Test render_checkbox_field outputs checkbox input.
     */
    public function testRenderCheckboxFieldOutputsCheckboxInput(): void
    {
        Functions\when('get_option')->justReturn(['enable_single_logout' => true]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        ob_start();
        $this->admin->render_checkbox_field(['field' => 'enable_single_logout']);
        $output = ob_get_clean();

        $this->assertStringContainsString('type="checkbox"', $output);
        $this->assertStringContainsString('name="secure_oidc_login_settings[enable_single_logout]"', $output);
        $this->assertStringContainsString('checked', $output);
    }

    /**
     * Test render_checkbox_field outputs unchecked when value is false.
     */
    public function testRenderCheckboxFieldOutputsUncheckedWhenFalse(): void
    {
        Functions\when('get_option')->justReturn(['enable_single_logout' => false]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        ob_start();
        $this->admin->render_checkbox_field(['field' => 'enable_single_logout']);
        $output = ob_get_clean();

        $this->assertStringContainsString('type="checkbox"', $output);
        $this->assertStringNotContainsString('checked', $output);
    }

    public function testVerifiedEmailStaysEnabledOnUnrelatedSaveAfterOverrideRemoval(): void
    {
        $_POST['_wpnonce'] = 'valid-nonce';
        putenv('SECURE_OIDC_REQUIRE_VERIFIED_EMAIL=false');

        try {
            $settings = $this->admin->sanitize_settings([]);
            $this->assertArrayNotHasKey('require_verified_email', $settings);
            putenv('SECURE_OIDC_REQUIRE_VERIFIED_EMAIL');

            Functions\when('get_option')->justReturn($settings);
            Functions\when('esc_attr')->alias(fn($v) => $v);
            Functions\when('esc_html')->alias(fn($v) => $v);
            $field = $this->registeredSettingsFields()['require_verified_email'];
            ob_start();
            $field['callback']($field['args']);
            $output = ob_get_clean();

            $this->assertStringNotContainsString('Security Warning:', $output);
            $this->assertStringNotContainsString(' disabled', $output);
            $this->assertSame(1, preg_match(
                '/<input type="checkbox" name="secure_oidc_login_settings\[require_verified_email\]" value="([^"]+)" checked\b/',
                $output,
                $matches
            ));

            $saved = $this->admin->sanitize_settings([
                'login_button_text' => 'Sign in',
                'require_verified_email' => $matches[1],
            ]);
            $this->assertSame('Sign in', $saved['login_button_text']);
            $this->assertTrue($saved['require_verified_email']);
        } finally {
            putenv('SECURE_OIDC_REQUIRE_VERIFIED_EMAIL');
            unset($_POST['_wpnonce']);
        }
    }

    /**
     * Test render_checkbox_field shows security warning when require_verified_email is disabled.
     */
    public function testRenderCheckboxFieldShowsSecurityWarningForDisabledEmailVerification(): void
    {
        Functions\when('get_option')->justReturn(['require_verified_email' => false]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        $field = $this->registeredSettingsFields()['require_verified_email'];
        ob_start();
        $field['callback']($field['args']);
        $output = ob_get_clean();

        $this->assertStringContainsString('type="checkbox"', $output);
        $this->assertStringNotContainsString('checked', $output);
        $this->assertStringContainsString('Security Warning:', $output);
        $this->assertStringContainsString('account takeover', $output);
    }

    /**
     * Test render_checkbox_field does not show security warning when require_verified_email is enabled.
     */
    public function testRenderCheckboxFieldNoWarningWhenEmailVerificationEnabled(): void
    {
        Functions\when('get_option')->justReturn(['require_verified_email' => true]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        ob_start();
        $this->admin->render_checkbox_field(['field' => 'require_verified_email']);
        $output = ob_get_clean();

        $this->assertStringNotContainsString('Security Warning:', $output);
    }

    /**
     * Test render_checkbox_field includes description when provided.
     */
    public function testRenderCheckboxFieldIncludesDescription(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);

        ob_start();
        $this->admin->render_checkbox_field([
            'field' => 'create_users',
            'description' => 'Allow automatic user creation',
        ]);
        $output = ob_get_clean();

        $this->assertStringContainsString('Allow automatic user creation', $output);
        $this->assertStringContainsString('class="description"', $output);
    }

    /**
     * Locked and unlocked checkboxes render the same effective value as runtime.
     *
     * @dataProvider checkboxEnvironmentProvider
     */
    public function testRenderCheckboxFieldUsesEffectiveBooleanValue(
        ?string $environmentValue,
        bool $storedValue,
        bool $expectedChecked,
        bool $expectedDisabled
    ): void {
        Functions\when('get_option')->justReturn(['enable_single_logout' => $storedValue]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        if (null === $environmentValue) {
            putenv('SECURE_OIDC_ENABLE_SINGLE_LOGOUT');
        } else {
            putenv('SECURE_OIDC_ENABLE_SINGLE_LOGOUT=' . $environmentValue);
        }

        try {
            ob_start();
            $this->admin->render_checkbox_field(['field' => 'enable_single_logout']);
            $output = (string) ob_get_clean();

            $this->assertSame($expectedChecked, str_contains($output, 'value="1" checked'));
            $this->assertSame($expectedDisabled, str_contains($output, ' disabled'));
            $this->assertSame($expectedDisabled, str_contains($output, 'overridden by'));
        } finally {
            putenv('SECURE_OIDC_ENABLE_SINGLE_LOGOUT');
        }
    }

    /**
     * @return array<string, array{?string, bool, bool, bool}>
     */
    public static function checkboxEnvironmentProvider(): array
    {
        return [
            'true override' => ['true', false, true, true],
            'false override' => ['false', true, false, true],
            'unset with stored true' => [null, true, true, false],
            'unset with stored false' => [null, false, false, false],
            'invalid with stored true' => ['invalid', true, true, false],
            'invalid with stored false' => ['invalid', false, false, false],
        ];
    }

    /**
     * @dataProvider numberFieldEnvironmentProvider
     */
    public function testRenderNumberFieldUsesEffectiveValue(
        string $field,
        ?string $environmentValue,
        int $expectedValue,
        bool $locked
    ): void {
        Functions\when('get_option')->justReturn([$field => 600]);
        Functions\when('esc_attr')->alias(fn($v) => htmlspecialchars((string) $v, ENT_QUOTES));
        Functions\when('esc_html')->alias(fn($v) => htmlspecialchars($v, ENT_QUOTES));
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        $variable = 'SECURE_OIDC_' . strtoupper($field);
        $previous = getenv($variable);
        putenv(null === $environmentValue ? $variable : $variable . '=' . $environmentValue);
        try {
            ob_start();
            $this->admin->render_number_field([
                'field' => $field,
                'description' => 'Seconds & limits',
            ]);
            $output = (string) ob_get_clean();
        } finally {
            putenv(false === $previous ? $variable : $variable . '=' . $previous);
        }

        $this->assertStringContainsString('value="' . $expectedValue . '"', $output);
        $this->assertSame($locked, str_contains($output, ' disabled'));
        $this->assertSame($locked, str_contains($output, "This setting is overridden by the {$variable} environment variable."));
        $this->assertStringNotContainsString('<script>', $output);
        if (!$locked) {
            $this->assertStringContainsString('Seconds &amp; limits', $output);
        }
    }

    /**
     * @return array<string, array{string, ?string, int, bool}>
     */
    public static function numberFieldEnvironmentProvider(): array
    {
        return [
            'zero disables authentication age' => ['max_age', '0', 0, true],
            'positive age' => ['max_age', '900', 900, true],
            'negative age is off' => ['max_age', '-60', 0, true],
            'only the integer value is displayed' => ['max_age', '120"><script>', 120, true],
            'empty override' => ['max_age', '', 600, false],
            'unset override' => ['max_age', null, 600, false],
            'refresh buffer ignores environment' => ['token_refresh_buffer', '900', 600, false],
        ];
    }

    /**
     * Test render_number_field outputs number input with value.
     */
    public function testRenderNumberFieldOutputsNumberInputWithValue(): void
    {
        Functions\when('get_option')->justReturn(['token_expiry_buffer' => 300]);
        Functions\when('esc_attr')->alias(fn($v) => (string) $v);

        ob_start();
        $this->admin->render_number_field(['field' => 'token_expiry_buffer', 'default' => 60]);
        $output = ob_get_clean();

        $this->assertStringContainsString('type="number"', $output);
        $this->assertStringContainsString('name="secure_oidc_login_settings[token_expiry_buffer]"', $output);
        $this->assertStringContainsString('value="300"', $output);
    }

    /**
     * Test render_number_field uses default when no value set.
     */
    public function testRenderNumberFieldUsesDefaultWhenNoValueSet(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => (string) $v);

        ob_start();
        $this->admin->render_number_field(['field' => 'token_expiry_buffer', 'default' => 60]);
        $output = ob_get_clean();

        $this->assertStringContainsString('value="60"', $output);
    }

    /**
     * Test render_number_field includes min and max attributes.
     */
    public function testRenderNumberFieldIncludesMinMaxAttributes(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => (string) $v);

        ob_start();
        $this->admin->render_number_field([
            'field' => 'token_expiry_buffer',
            'default' => 60,
            'min' => 0,
            'max' => 3600,
        ]);
        $output = ob_get_clean();

        $this->assertStringContainsString('min="0"', $output);
        $this->assertStringContainsString('max="3600"', $output);
    }

    /**
     * Test render_number_field includes description when provided.
     */
    public function testRenderNumberFieldIncludesDescription(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => (string) $v);
        Functions\when('esc_html')->alias(fn($v) => $v);

        ob_start();
        $this->admin->render_number_field([
            'field' => 'token_expiry_buffer',
            'default' => 60,
            'description' => 'Buffer in seconds before token expiry',
        ]);
        $output = ob_get_clean();

        $this->assertStringContainsString('Buffer in seconds before token expiry', $output);
        $this->assertStringContainsString('class="description"', $output);
    }

    /**
     * Test render_role_field outputs select element.
     */
    public function testRenderRoleFieldOutputsSelectElement(): void
    {
        Functions\when('get_option')->justReturn(['default_role' => 'subscriber']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('wp_dropdown_roles')->justReturn(null);

        ob_start();
        $this->admin->render_role_field(['field' => 'default_role']);
        $output = ob_get_clean();

        $this->assertStringContainsString('<select', $output);
        $this->assertStringContainsString('name="secure_oidc_login_settings[default_role]"', $output);
        $this->assertStringContainsString('id="default_role"', $output);
    }

    /**
     * Test render_role_field defaults to subscriber when no value set.
     */
    public function testRenderRoleFieldDefaultsToSubscriber(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);

        $selectedRole = null;
        Functions\when('wp_dropdown_roles')->alias(function ($role) use (&$selectedRole) {
            $selectedRole = $role;
        });

        ob_start();
        $this->admin->render_role_field(['field' => 'default_role']);
        ob_get_clean();

        $this->assertSame('subscriber', $selectedRole);
    }

    /**
     * Test render_role_field includes description.
     */
    public function testRenderRoleFieldIncludesDescription(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('wp_dropdown_roles')->justReturn(null);

        ob_start();
        $this->admin->render_role_field(['field' => 'default_role']);
        $output = ob_get_clean();

        $this->assertStringContainsString('Role assigned to new users', $output);
        $this->assertStringContainsString('class="description"', $output);
    }

    /**
     * Test admin_notices shows warning when OIDC not configured.
     */
    public function testAdminNoticesShowsWarningWhenOidcNotConfigured(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('get_transient')->justReturn(false);
        Functions\when('set_transient')->justReturn(true);

        $_GET['page'] = 'secure-oidc-login';

        ob_start();
        $this->admin->admin_notices();
        $output = ob_get_clean();

        $this->assertStringContainsString('notice-warning', $output);
    }

    /**
     * Test admin_notices does not show on other admin pages.
     */
    public function testAdminNoticesDoesNotShowOnOtherPages(): void
    {
        $_GET['page'] = 'other-plugin';

        ob_start();
        $this->admin->admin_notices();
        $output = ob_get_clean();

        $this->assertEmpty($output);
    }

    /**
     * Test admin_notices shows error when native login disabled but OIDC not configured.
     */
    public function testAdminNoticesShowsErrorWhenNativeLoginDisabledWithoutOidc(): void
    {
        Functions\when('get_option')->justReturn([
            'disable_native_login' => true,
            // Missing client_id, authorization_endpoint, token_endpoint
        ]);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('get_transient')->justReturn(false);
        Functions\when('set_transient')->justReturn(true);

        $_GET['page'] = 'secure-oidc-login';

        ob_start();
        $this->admin->admin_notices();
        $output = ob_get_clean();

        $this->assertStringContainsString('notice-error', $output);
        $this->assertStringContainsString('locked out', $output);
    }

    /**
     * Native-login warnings follow the effective boolean setting.
     *
     * @dataProvider nativeLoginNoticeEnvironmentProvider
     */
    public function testAdminNoticesUseEffectiveNativeLoginSetting(
        ?string $environmentValue,
        bool $storedValue,
        bool $expectWarning
    ): void {
        Functions\when('get_option')->justReturn(['disable_native_login' => $storedValue]);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('get_transient')->justReturn(false);

        if (null === $environmentValue) {
            putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN');
        } else {
            putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN=' . $environmentValue);
        }
        $_GET['page'] = 'secure-oidc-login';

        try {
            ob_start();
            $this->admin->admin_notices();
            $output = (string) ob_get_clean();

            $this->assertSame($expectWarning, str_contains($output, 'Users may be locked out'));
        } finally {
            putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN');
            unset($_GET['page']);
        }
    }

    /**
     * @return array<string, array{?string, bool, bool}>
     */
    public static function nativeLoginNoticeEnvironmentProvider(): array
    {
        return [
            'true override' => ['true', false, true],
            'false override' => ['false', true, false],
            'unset fallback' => [null, true, true],
            'invalid true fallback' => ['invalid', true, true],
            'invalid false fallback' => ['invalid', false, false],
        ];
    }

    /**
     * Show the emergency URL only when the bypass is explicitly enabled.
     *
     * @dataProvider bypassNoticeEnvironmentProvider
     */
    public function testAdminNoticesUseEmergencyBypassSetting(?string $value, bool $enabled): void
    {
        Functions\when('get_option')->justReturn([
            'disable_native_login' => true,
            'client_id' => 'test-client',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
            'token_endpoint' => 'https://idp.example.com/token',
        ]);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('wp_login_url')->justReturn('https://example.com/wp-login.php');
        Functions\when('get_transient')->justReturn(false);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('admin_url')->justReturn('https://example.com/wp-admin/');
        Functions\when('wp_nonce_field')->justReturn(null);

        $previousBypass = getenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS');
        $previousNative = getenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN');
        $previousPage = $_GET['page'] ?? null;
        putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN=true');
        putenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS' . (null === $value ? '' : '=' . $value));
        $_GET['page'] = 'secure-oidc-login';

        ob_start();
        try {
            $this->admin->admin_notices();
            $output = (string) ob_get_contents();
        } finally {
            ob_end_clean();
            putenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS' . (false === $previousBypass ? '' : '=' . $previousBypass));
            putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN' . (false === $previousNative ? '' : '=' . $previousNative));
            if (null === $previousPage) {
                unset($_GET['page']);
            } else {
                $_GET['page'] = $previousPage;
            }
        }

        if ($enabled) {
            $this->assertStringContainsString('notice-info', $output);
            $this->assertStringContainsString('Emergency admin access', $output);
            $this->assertStringContainsString('https://example.com/wp-login.php?native=1', $output);
        } else {
            $this->assertStringNotContainsString('Emergency admin access', $output);
            $this->assertStringNotContainsString('?native=1', $output);
        }
    }

    /**
     * @return array<string, array{?string, bool}>
     */
    public static function bypassNoticeEnvironmentProvider(): array
    {
        return [
            'true' => ['true', true],
            'one' => ['1', true],
            'yes' => ['yes', true],
            'on' => ['on', true],
            'mixed case' => ['YeS', true],
            'false' => ['false', false],
            'zero' => ['0', false],
            'no' => ['no', false],
            'off' => ['off', false],
            'invalid' => ['invalid', false],
            'unset' => [null, false],
        ];
    }

    // =========================================================================
    // Token Endpoint Auth Method Radio Field Tests
    // =========================================================================

    /**
     * Test render_radio_field outputs both radio options.
     */
    public function testRenderRadioFieldOutputsBothOptions(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('checked')->alias(fn($checked, $current, $echo = true) => $checked === $current ? 'checked=\'checked\'' : '');

        putenv('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD');

        ob_start();
        $this->admin->render_radio_field([
            'field' => 'token_endpoint_auth_method',
            'options' => [
                'client_secret_basic' => 'Client Secret Basic (credentials in Authorization header)',
                'client_secret_post' => 'Client Secret Post (credentials in request body)',
            ],
            'default' => 'client_secret_basic',
        ]);
        $output = ob_get_clean();

        $this->assertStringContainsString('type="radio"', $output);
        $this->assertStringContainsString('value="client_secret_basic"', $output);
        $this->assertStringContainsString('value="client_secret_post"', $output);
        $this->assertStringContainsString('Client Secret Basic', $output);
        $this->assertStringContainsString('Client Secret Post', $output);
    }

    /**
     * Test render_radio_field selects default value when no option stored.
     */
    public function testRenderRadioFieldSelectsDefaultValue(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('checked')->alias(fn($checked, $current, $echo = true) => $checked === $current ? 'checked=\'checked\'' : '');

        putenv('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD');

        ob_start();
        $this->admin->render_radio_field([
            'field' => 'token_endpoint_auth_method',
            'options' => [
                'client_secret_basic' => 'Basic',
                'client_secret_post' => 'Post',
            ],
            'default' => 'client_secret_basic',
        ]);
        $output = ob_get_clean();

        // The default option should be checked
        $this->assertMatchesRegularExpression(
            '/value="client_secret_basic".*checked/',
            $output
        );
    }

    /**
     * Test render_radio_field disables inputs when env var is set.
     */
    public function testRenderRadioFieldDisabledWhenEnvVarSet(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('checked')->alias(fn($checked, $current, $echo = true) => $checked === $current ? 'checked=\'checked\'' : '');

        putenv('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD=client_secret_post');

        ob_start();
        $this->admin->render_radio_field([
            'field' => 'token_endpoint_auth_method',
            'options' => [
                'client_secret_basic' => 'Basic',
                'client_secret_post' => 'Post',
            ],
            'default' => 'client_secret_basic',
        ]);
        $output = ob_get_clean();

        $this->assertStringContainsString('disabled', $output);
        $this->assertStringContainsString('overridden by', $output);
        $this->assertStringContainsString('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD', $output);

        putenv('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD');
    }

    /**
     * Test render_radio_field uses env var value when set.
     */
    public function testRenderRadioFieldUsesEnvVarValue(): void
    {
        Functions\when('get_option')->justReturn(['token_endpoint_auth_method' => 'client_secret_basic']);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('checked')->alias(fn($checked, $current, $echo = true) => $checked === $current ? 'checked=\'checked\'' : '');

        putenv('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD=client_secret_post');

        ob_start();
        $this->admin->render_radio_field([
            'field' => 'token_endpoint_auth_method',
            'options' => [
                'client_secret_basic' => 'Basic',
                'client_secret_post' => 'Post',
            ],
            'default' => 'client_secret_basic',
        ]);
        $output = ob_get_clean();

        // Env var value (client_secret_post) should be checked, not the stored value
        $this->assertMatchesRegularExpression(
            '/value="client_secret_post".*checked/',
            $output
        );

        putenv('SECURE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD');
    }

    /**
     * Test sanitize_settings validates token_endpoint_auth_method.
     */
    public function testSanitizeSettingsValidatesTokenEndpointAuthMethod(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'token_endpoint_auth_method' => 'client_secret_post',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('client_secret_post', $result['token_endpoint_auth_method']);
    }

    /**
     * Test sanitize_settings defaults invalid token_endpoint_auth_method to client_secret_basic.
     */
    public function testSanitizeSettingsDefaultsInvalidAuthMethod(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'token_endpoint_auth_method' => 'invalid_method',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('client_secret_basic', $result['token_endpoint_auth_method']);
    }

    /**
     * Test sanitize_settings defaults missing token_endpoint_auth_method.
     */
    public function testSanitizeSettingsDefaultsMissingAuthMethod(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('client_secret_basic', $result['token_endpoint_auth_method']);
    }

    /**
     * Every environment-controlled field retains its stored value when locked,
     * except credentials, whose database copies are cleared.
     *
     * @dataProvider overriddenSubmissionProvider
     */
    public function testSanitizeSettingsPreservesAllOverriddenFields(bool $submitInput): void
    {
        $stored = [
            'client_id' => 'stored-client-id',
            'client_secret' => 'stored-client-secret',
            'scope' => 'stored-scope',
            'acr_values' => 'stored-acr',
            'login_button_text' => 'Stored login',
            'username_claim' => 'stored_username',
            'email_claim' => 'stored_email',
            'first_name_claim' => 'stored_first_name',
            'last_name_claim' => 'stored_last_name',
            'default_role' => 'subscriber',
            'allowed_email_domains' => 'stored.example.com',
            'authorization_endpoint' => 'https://stored.example.com/authorize',
            'token_endpoint' => 'https://stored.example.com/token',
            'userinfo_endpoint' => 'https://stored.example.com/userinfo',
            'end_session_endpoint' => 'https://stored.example.com/logout',
            'jwks_uri' => 'https://stored.example.com/jwks',
            'issuer' => 'https://stored.example.com',
            'enable_single_logout' => true,
            'create_users' => false,
            'require_verified_email' => true,
            'disable_native_login' => false,
            'enable_auto_token_refresh' => true,
            'enforce_refresh_token_rotation' => false,
            'enforce_acr' => true,
            'remember_user' => false,
            'enable_backchannel_logout' => true,
            'token_refresh_buffer' => 300,
            'max_age' => 120,
            'token_endpoint_auth_method' => 'client_secret_basic',
            'prompt' => 'consent',
        ];
        $environment = [
            'client_id' => 'environment-client-id',
            'client_secret' => 'environment-client-secret',
            'scope' => 'environment-scope',
            'acr_values' => 'environment-acr',
            'login_button_text' => 'Environment login',
            'username_claim' => 'environment_username',
            'email_claim' => 'environment_email',
            'first_name_claim' => 'environment_first_name',
            'last_name_claim' => 'environment_last_name',
            'default_role' => 'administrator',
            'allowed_email_domains' => 'environment.example.com',
            'authorization_endpoint' => 'https://environment.example.com/authorize',
            'token_endpoint' => 'https://environment.example.com/token',
            'userinfo_endpoint' => 'https://environment.example.com/userinfo',
            'end_session_endpoint' => 'https://environment.example.com/logout',
            'jwks_uri' => 'https://environment.example.com/jwks',
            'issuer' => 'https://environment.example.com',
            'enable_single_logout' => 'false',
            'create_users' => 'true',
            'require_verified_email' => 'false',
            'disable_native_login' => 'true',
            'enable_auto_token_refresh' => 'false',
            'enforce_refresh_token_rotation' => 'true',
            'enforce_acr' => 'false',
            'remember_user' => 'true',
            'enable_backchannel_logout' => 'false',
            'token_refresh_buffer' => '3600',
            'max_age' => '600',
            'token_endpoint_auth_method' => 'client_secret_post',
            'prompt' => 'login',
        ];
        $submitted = [
            'client_id' => 'submitted-client-id',
            'client_secret' => 'submitted-client-secret',
            'scope' => 'submitted-scope',
            'acr_values' => 'submitted-acr',
            'login_button_text' => 'Submitted login',
            'username_claim' => 'submitted_username',
            'email_claim' => 'submitted_email',
            'first_name_claim' => 'submitted_first_name',
            'last_name_claim' => 'submitted_last_name',
            'default_role' => 'editor',
            'allowed_email_domains' => 'submitted.example.com',
            'authorization_endpoint' => 'https://submitted.example.com/authorize',
            'token_endpoint' => 'https://submitted.example.com/token',
            'userinfo_endpoint' => 'https://submitted.example.com/userinfo',
            'end_session_endpoint' => 'https://submitted.example.com/logout',
            'jwks_uri' => 'https://submitted.example.com/jwks',
            'issuer' => 'https://submitted.example.com',
            'enable_single_logout' => '0',
            'create_users' => '1',
            'require_verified_email' => '0',
            'disable_native_login' => '1',
            'enable_auto_token_refresh' => '0',
            'enforce_refresh_token_rotation' => '1',
            'enforce_acr' => '0',
            'remember_user' => '1',
            'enable_backchannel_logout' => '0',
            'token_refresh_buffer' => '600',
            'max_age' => '900',
            'token_endpoint_auth_method' => 'client_secret_post',
            'prompt' => 'select_account',
        ];

        Functions\when('get_option')->justReturn($stored);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);
        $_POST['_wpnonce'] = 'valid-nonce';

        foreach ($environment as $field => $value) {
            putenv('SECURE_OIDC_' . strtoupper($field) . '=' . $value);
        }

        try {
            $result = $this->admin->sanitize_settings($submitInput ? $submitted : []);

            $expected = $stored;
            $expected['client_id'] = '';
            $expected['client_secret'] = '';
            $expected['default_role'] = $submitInput ? 'editor' : '';
            $expected['token_refresh_buffer'] = $submitInput ? 600 : 300;

            foreach ($expected as $field => $value) {
                $this->assertSame($value, $result[$field], $field);
            }
        } finally {
            foreach (array_keys($environment) as $field) {
                putenv('SECURE_OIDC_' . strtoupper($field));
            }
            unset($_POST['_wpnonce']);
        }
    }

    /**
     * @dataProvider overriddenSubmissionProvider
     */
    public function testSanitizeSettingsLeavesUnsetOverriddenCheckboxesAbsent(bool $submitInput): void
    {
        $_POST['_wpnonce'] = 'valid-nonce';
        putenv('SECURE_OIDC_REMEMBER_USER=false');
        putenv('SECURE_OIDC_REQUIRE_VERIFIED_EMAIL=false');
        putenv('SECURE_OIDC_CREATE_USERS=true');

        try {
            $result = $this->admin->sanitize_settings($submitInput ? [
                'remember_user' => '0',
                'require_verified_email' => '0',
                'create_users' => '1',
            ] : []);

            $this->assertArrayNotHasKey('remember_user', $result);
            $this->assertArrayNotHasKey('require_verified_email', $result);
            $this->assertArrayNotHasKey('create_users', $result);
        } finally {
            putenv('SECURE_OIDC_REMEMBER_USER');
            putenv('SECURE_OIDC_REQUIRE_VERIFIED_EMAIL');
            putenv('SECURE_OIDC_CREATE_USERS');
            unset($_POST['_wpnonce']);
        }

        $this->assertTrue(\Secure_OIDC_Login::get_bool_setting('remember_user', $result, true));
        $this->assertTrue(\Secure_OIDC_Login::get_bool_setting('require_verified_email', $result, true));
        $this->assertFalse(\Secure_OIDC_Login::get_bool_setting('create_users', $result));
    }

    public function testSanitizeSettingsAcceptsCheckboxChangesWithInvalidOverrides(): void
    {
        Functions\when('get_option')->justReturn(['remember_user' => false, 'create_users' => true]);
        $_POST['_wpnonce'] = 'valid-nonce';
        putenv('SECURE_OIDC_REMEMBER_USER=invalid');
        putenv('SECURE_OIDC_CREATE_USERS=invalid');

        try {
            $result = $this->admin->sanitize_settings(['remember_user' => '1']);

            $this->assertTrue($result['remember_user']);
            $this->assertFalse($result['create_users']);
        } finally {
            putenv('SECURE_OIDC_REMEMBER_USER');
            putenv('SECURE_OIDC_CREATE_USERS');
            unset($_POST['_wpnonce']);
        }
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function overriddenSubmissionProvider(): array
    {
        return [
            'disabled fields omitted' => [false],
            'disabled fields submitted by a crafted request' => [true],
        ];
    }

    // =========================================================================
    // ACR Values Settings Tests
    // =========================================================================

    /**
     * Test sanitize_settings handles acr_values as text field.
     */
    public function testSanitizeSettingsHandlesAcrValuesAsTextField(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        putenv('SECURE_OIDC_ACR_VALUES');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'acr_values' => 'urn:mace:incommon:iap:silver urn:mace:incommon:iap:bronze',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame('urn:mace:incommon:iap:silver urn:mace:incommon:iap:bronze', $result['acr_values']);
    }

    /**
     * Test sanitize_settings handles enforce_acr as boolean checkbox.
     */
    public function testSanitizeSettingsHandlesEnforceAcrAsBoolean(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // Checked
        $input = ['enforce_acr' => '1'];
        $result = $this->admin->sanitize_settings($input);
        $this->assertTrue($result['enforce_acr']);

        // Unchecked (missing from input)
        $input = [];
        $result = $this->admin->sanitize_settings($input);
        $this->assertFalse($result['enforce_acr']);
    }

    /**
     * Test sanitize_settings triggers error for acr_values exceeding max length.
     */
    public function testSanitizeSettingsTriggersErrorForLongAcrValues(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $settingsErrorAdded = false;
        Functions\when('add_settings_error')->alias(function ($setting, $code, $message) use (&$settingsErrorAdded) {
            if ($code === 'acr_values_too_long') {
                $settingsErrorAdded = true;
            }
        });

        putenv('SECURE_OIDC_ACR_VALUES');

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'acr_values' => str_repeat('a', 1025),
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertTrue($settingsErrorAdded, 'Settings error should be triggered for long acr_values');
        // Value should be preserved from existing settings (empty in this case)
        $this->assertSame('', $result['acr_values']);
    }

    /**
     * Test get_max_lengths includes acr_values with value 1024.
     */
    public function testGetMaxLengthsIncludesAcrValues(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Admin::class, 'get_max_lengths');
        $reflection->setAccessible(true);

        $maxLengths = $reflection->invoke($this->admin);

        $this->assertArrayHasKey('acr_values', $maxLengths);
        $this->assertSame(1024, $maxLengths['acr_values']);
    }

    /**
     * Test sanitize_settings parses and stores valid signing algorithms from discovery.
     */
    public function testSanitizeSettingsStoresDiscoveredSigningAlgorithms(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        $input = [
            'id_token_signing_alg_values_supported' => json_encode(['RS256', 'ES256']),
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame(['RS256', 'ES256'], $result['id_token_signing_alg_values_supported']);
    }

    /**
     * Test sanitize_settings filters out unsafe algorithms from discovery.
     *
     * If an IdP's discovery document includes symmetric algorithms, they should
     * be filtered out by the intersection with OIDC_Client::ALLOWED_JWT_ALGORITHMS.
     */
    public function testSanitizeSettingsFiltersUnsafeAlgorithmsFromDiscovery(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // Simulate an IdP that claims to support HS256 and RS256
        $input = [
            'id_token_signing_alg_values_supported' => json_encode(['RS256', 'HS256', 'none']),
        ];

        $result = $this->admin->sanitize_settings($input);

        // Only RS256 should survive the intersection with ALLOWED_JWT_ALGORITHMS
        $this->assertSame(['RS256'], $result['id_token_signing_alg_values_supported']);
    }

    /**
     * Test sanitize_settings preserves existing algorithms when input is empty.
     */
    public function testSanitizeSettingsPreservesExistingAlgorithmsWhenInputEmpty(): void
    {
        Functions\when('get_option')->justReturn([
            'id_token_signing_alg_values_supported' => ['RS256', 'ES256'],
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // No algorithm field in input (form submitted without discovery)
        $input = [];

        $result = $this->admin->sanitize_settings($input);

        $this->assertSame(['RS256', 'ES256'], $result['id_token_signing_alg_values_supported']);
    }

    /**
     * Test sanitize_settings handles invalid JSON in algorithm field.
     */
    public function testSanitizeSettingsHandlesInvalidJsonInAlgorithmField(): void
    {
        Functions\when('get_option')->justReturn([
            'id_token_signing_alg_values_supported' => ['RS256'],
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // Invalid JSON in the field
        $input = [
            'id_token_signing_alg_values_supported' => 'not-valid-json',
        ];

        $result = $this->admin->sanitize_settings($input);

        // Should preserve existing value
        $this->assertSame(['RS256'], $result['id_token_signing_alg_values_supported']);
    }

    /**
     * Test admin_notices shows domain filtering notice when domains configured.
     */
    public function testAdminNoticesShowsDomainFilteringNotice(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
            'token_endpoint' => 'https://idp.example.com/token',
            'allowed_email_domains' => 'example.com,test.org',
        ]);
        Functions\when('esc_html')->alias(fn($v) => $v);
        Functions\when('esc_html__')->alias(fn($v, $d) => $v);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('getenv')->justReturn(false);
        Functions\when('get_transient')->justReturn(false);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('admin_url')->justReturn('https://example.com/wp-admin/');
        Functions\when('wp_nonce_field')->justReturn(null);

        $_GET['page'] = 'secure-oidc-login';

        ob_start();
        $this->admin->admin_notices();
        $output = ob_get_clean();

        $this->assertStringContainsString('Email Domain Filtering Active', $output);
        $this->assertStringContainsString('example.com,test.org', $output);
    }

    /**
     * Test render_signing_alg_hidden_field outputs hidden input with stored algorithms.
     */
    public function testRenderSigningAlgHiddenFieldWithStoredAlgorithms(): void
    {
        Functions\when('get_option')->justReturn([
            'id_token_signing_alg_values_supported' => ['RS256', 'ES256'],
        ]);
        Functions\when('esc_attr')->alias(fn($v) => $v);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        ob_start();
        $this->admin->render_signing_alg_hidden_field();
        $output = ob_get_clean();

        $this->assertStringContainsString('type="hidden"', $output);
        $this->assertStringContainsString('name="secure_oidc_login_settings[id_token_signing_alg_values_supported]"', $output);
        $this->assertStringContainsString('["RS256","ES256"]', $output);
    }

    /**
     * Test render_signing_alg_hidden_field outputs empty value when no algorithms stored.
     */
    public function testRenderSigningAlgHiddenFieldWithNoStoredAlgorithms(): void
    {
        Functions\when('get_option')->justReturn([]);
        Functions\when('esc_attr')->alias(fn($v) => $v);

        ob_start();
        $this->admin->render_signing_alg_hidden_field();
        $output = ob_get_clean();

        $this->assertStringContainsString('type="hidden"', $output);
        $this->assertStringContainsString('value=""', $output);
    }

    /**
     * Test render_signing_alg_hidden_field handles non-array value gracefully.
     */
    public function testRenderSigningAlgHiddenFieldWithNonArrayValue(): void
    {
        Functions\when('get_option')->justReturn([
            'id_token_signing_alg_values_supported' => 'not-an-array',
        ]);
        Functions\when('esc_attr')->alias(fn($v) => $v);

        ob_start();
        $this->admin->render_signing_alg_hidden_field();
        $output = ob_get_clean();

        $this->assertStringContainsString('value=""', $output);
    }

    private function registeredSettingsFields(): array
    {
        $registered_fields = [];

        Functions\when('register_setting')->justReturn(null);
        Functions\when('add_settings_section')->justReturn(null);
        Functions\when('__')->alias(fn($v, $d = '') => $v);
        Functions\when('esc_html__')->alias(fn($v, $d = '') => $v);
        Functions\when('add_settings_field')->alias(function ($id, $title, $callback, $page, $section, $args = []) use (&$registered_fields) {
            $registered_fields[$id] = [
                'title' => $title,
                'callback' => $callback,
                'args' => $args,
                'section' => $section,
            ];
        });

        $this->admin->register_settings();
        return $registered_fields;
    }

    /**
     * Test register_settings registers the signing algorithm hidden field.
     */
    public function testRegisterSettingsRegistersSigningAlgField(): void
    {
        $registered_fields = $this->registeredSettingsFields();

        $this->assertArrayHasKey('id_token_signing_alg_values_supported', $registered_fields);
        $this->assertSame('', $registered_fields['id_token_signing_alg_values_supported']['title']);
        $this->assertSame('oidc_provider_section', $registered_fields['id_token_signing_alg_values_supported']['section']);
    }

    // =========================================================================
    // Object Cache Invalidation Tests
    // =========================================================================

    /**
     * Test constructor registers the update_option cache invalidation hook.
     */
    public function testConstructorRegistersSettingsCacheInvalidationHook(): void
    {
        $registered_actions = [];

        Functions\when('add_action')->alias(function ($hook, $callback, $priority = 10, $accepted_args = 1) use (&$registered_actions) {
            $registered_actions[] = [
                'hook' => $hook,
                'callback' => $callback,
                'priority' => $priority,
                'accepted_args' => $accepted_args,
            ];
        });

        $admin = new OIDC_Admin();

        $found = false;
        foreach ($registered_actions as $action) {
            if ('update_option_secure_oidc_login_settings' === $action['hook']
                && is_array($action['callback'])
                && $action['callback'][1] === 'invalidate_settings_cache'
            ) {
                $found = true;
                $this->assertSame(10, $action['priority']);
                $this->assertSame(0, $action['accepted_args']);
                break;
            }
        }

        $this->assertTrue($found, 'update_option_secure_oidc_login_settings hook should be registered');
    }

    /**
     * Test invalidate_settings_cache deletes the alloptions cache key.
     */
    public function testInvalidateSettingsCacheDeletesAlloptionsCache(): void
    {
        $deleted_cache_keys = [];

        Functions\when('wp_cache_delete')->alias(function ($key, $group = '') use (&$deleted_cache_keys) {
            $deleted_cache_keys[] = ['key' => $key, 'group' => $group];
            return true;
        });

        $this->admin->invalidate_settings_cache();

        $this->assertCount(1, $deleted_cache_keys);
        $this->assertSame('alloptions', $deleted_cache_keys[0]['key']);
        $this->assertSame('options', $deleted_cache_keys[0]['group']);
    }

    /**
     * Test handle_credential_deletion clears both option and alloptions cache.
     */
    public function testHandleCredentialDeletionClearsBothCacheGroups(): void
    {
        $deleted_cache_keys = [];

        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-id',
            'client_secret' => 'test-secret',
        ]);
        Functions\when('maybe_serialize')->alias(fn($data) => serialize($data));
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_safe_redirect')->alias(function () {
            // Throw to prevent the subsequent exit() from terminating PHPUnit
            throw new \RuntimeException('Redirect intercepted');
        });
        Functions\when('admin_url')->justReturn('https://example.com/wp-admin/options-general.php?page=secure-oidc-login');
        Functions\when('wp_cache_delete')->alias(function ($key, $group = '') use (&$deleted_cache_keys) {
            $deleted_cache_keys[] = ['key' => $key, 'group' => $group];
            return true;
        });

        // Mock $wpdb
        $wpdb = \Mockery::mock('wpdb');
        $wpdb->options = 'wp_options';
        $wpdb->shouldReceive('update')->once()->andReturn(1);
        $GLOBALS['wpdb'] = $wpdb;

        $_POST['_wpnonce'] = 'valid-nonce';

        // wp_safe_redirect throws to prevent exit() from killing PHPUnit
        try {
            $this->admin->handle_credential_deletion();
        } catch (\RuntimeException $e) {
            $this->assertSame('Redirect intercepted', $e->getMessage());
        }

        // Verify both cache keys were deleted
        $option_deleted = false;
        $alloptions_deleted = false;

        foreach ($deleted_cache_keys as $entry) {
            if ('secure_oidc_login_settings' === $entry['key'] && 'options' === $entry['group']) {
                $option_deleted = true;
            }
            if ('alloptions' === $entry['key'] && 'options' === $entry['group']) {
                $alloptions_deleted = true;
            }
        }

        $this->assertTrue($option_deleted, 'Individual option cache should be deleted');
        $this->assertTrue($alloptions_deleted, 'alloptions cache should be deleted');

        unset($GLOBALS['wpdb']);
    }

    /**
     * Test the settings-section descriptions render escaped paragraph text.
     *
     * Covers render_provider_section, render_login_section, render_token_section,
     * render_user_section, which output their text via esc_html__().
     */
    public function testRenderSectionDescriptionsOutputEscapedParagraphs(): void
    {
        $sections = [
            'render_provider_section' => 'identity provider',
            'render_login_section'    => 'OIDC login appears',
            'render_token_section'    => 'token refresh',
            'render_user_section'     => 'mapped to WordPress users',
        ];

        foreach ($sections as $method => $needle) {
            ob_start();
            $this->admin->{$method}();
            $output = ob_get_clean();

            $this->assertStringContainsString('<p>', $output, "{$method} should render a paragraph");
            $this->assertStringContainsString($needle, $output, "{$method} should render its description text");
        }
    }

    // =========================================================================
    // RFC 9207 iss Parameter Support Flag Tests
    // =========================================================================

    /**
     * Test sanitize_settings stores the iss-support flag from a fresh discovery.
     */
    public function testSanitizeSettingsSetsIssFlagFromDiscovery(): void
    {
        Functions\when('get_option')->justReturn([
            'issuer' => 'https://old-idp.example.com',
            'authorization_response_iss_parameter_supported' => false,
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // Discovery ran on this submission: issuer and flag submitted together
        $input = [
            'issuer' => 'https://new-idp.example.com',
            'authorization_response_iss_parameter_supported' => '1',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertTrue($result['authorization_response_iss_parameter_supported']);
    }

    /**
     * Test sanitize_settings clears the iss-support flag when the issuer changes
     * without a fresh discovery.
     *
     * The flag was discovered for a specific provider; carrying it over to a new
     * issuer could hard-break login against an IdP that never sends iss.
     */
    public function testSanitizeSettingsClearsIssFlagWhenIssuerChangesWithoutDiscovery(): void
    {
        Functions\when('get_option')->justReturn([
            'issuer' => 'https://old-idp.example.com',
            'authorization_response_iss_parameter_supported' => true,
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // Issuer manually changed; hidden iss field is empty (no discovery run)
        $input = [
            'issuer' => 'https://new-idp.example.com',
            'authorization_response_iss_parameter_supported' => '',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertFalse($result['authorization_response_iss_parameter_supported']);
    }

    /**
     * Test sanitize_settings preserves the iss-support flag when the issuer is unchanged.
     */
    public function testSanitizeSettingsPreservesIssFlagWhenIssuerUnchanged(): void
    {
        Functions\when('get_option')->justReturn([
            'issuer' => 'https://idp.example.com',
            'authorization_response_iss_parameter_supported' => true,
        ]);
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('wp_verify_nonce')->justReturn(true);

        $_POST['_wpnonce'] = 'valid-nonce';

        // Normal settings save: same issuer, hidden iss field empty
        $input = [
            'issuer' => 'https://idp.example.com',
            'authorization_response_iss_parameter_supported' => '',
        ];

        $result = $this->admin->sanitize_settings($input);

        $this->assertTrue($result['authorization_response_iss_parameter_supported']);
    }

    public function testLegacyEnvironmentOnlyIssuerIsBoundOnFirstSave(): void
    {
        $environment = $this->isolateEndpointEnvironment(null);
        $settings = ['issuer' => '', 'authorization_response_iss_parameter_supported' => true];
        Functions\when('get_option')->alias(static function () use (&$settings) {
            return $settings;
        });
        $_POST['_wpnonce'] = 'valid-nonce';

        try {
            $manual = $this->admin->sanitize_settings(['issuer' => 'https://manual.example.com']);
            $this->assertFalse($manual['authorization_response_iss_parameter_supported']);

            putenv('SECURE_OIDC_ISSUER=https://original.example.com');
            $settings = $this->admin->sanitize_settings([]);
            $this->assertSame('', $settings['issuer']);
            $this->assertTrue($settings['authorization_response_iss_parameter_supported']);

            putenv('SECURE_OIDC_ISSUER=https://replacement.example.com');
            $this->assertFalse($this->admin->sanitize_settings([])['authorization_response_iss_parameter_supported']);
        } finally {
            unset($_POST['_wpnonce']);
            $this->restoreEndpointEnvironment($environment);
        }
    }

    /**
     * @covers Secure_OIDC_Login::requires_response_iss
     */
    public function testIssuerOverrideScopesDiscoveryWithoutReplacingStoredUrls(): void
    {
        $environment = $this->isolateEndpointEnvironment(null);
        $settings = [
            'issuer' => 'https://stored.example.com',
            'token_endpoint' => 'https://stored.example.com/token',
            'authorization_response_iss_parameter_supported' => true,
        ];
        Functions\when('get_option')->alias(static function () use (&$settings) {
            return $settings;
        });
        $_POST['_wpnonce'] = 'valid-nonce';

        try {
            putenv('SECURE_OIDC_ISSUER=https://stored.example.com');
            putenv('SECURE_OIDC_TOKEN_ENDPOINT=https://override.example.com/token');
            $this->assertTrue($this->admin->sanitize_settings([])['authorization_response_iss_parameter_supported']);

            putenv('SECURE_OIDC_ISSUER=https://override.example.com');
            $settings = $this->admin->sanitize_settings([]);
            $this->assertSame('https://stored.example.com', $settings['issuer']);
            $this->assertSame('https://stored.example.com/token', $settings['token_endpoint']);
            $this->assertFalse($settings['authorization_response_iss_parameter_supported']);
            $this->assertFalse(\Secure_OIDC_Login::requires_response_iss($settings, 'https://override.example.com'));
            $this->assertTrue(\Secure_OIDC_Login::requires_response_iss($settings, $settings['issuer']));

            $settings = $this->admin->sanitize_settings(['authorization_response_iss_parameter_supported' => '1']);
            $settings = $this->admin->sanitize_settings([]);
            $this->assertTrue($settings['authorization_response_iss_parameter_supported']);
            $this->assertSame('https://stored.example.com', $settings['issuer']);
            $this->assertTrue(\Secure_OIDC_Login::requires_response_iss($settings, $settings['issuer']));

            $negative = $this->admin->sanitize_settings(['authorization_response_iss_parameter_supported' => '0']);
            $this->assertFalse(\Secure_OIDC_Login::requires_response_iss($negative, 'https://override.example.com'));
            $this->assertTrue(\Secure_OIDC_Login::requires_response_iss($negative, $settings['issuer']));

            putenv('SECURE_OIDC_ISSUER=https://third.example.com');
            $settings = $this->admin->sanitize_settings([]);
            $this->assertFalse($settings['authorization_response_iss_parameter_supported']);
            $this->assertFalse(\Secure_OIDC_Login::requires_response_iss($settings, 'https://third.example.com'));

            putenv('SECURE_OIDC_ISSUER');
            $this->assertTrue(\Secure_OIDC_Login::requires_response_iss($settings, $settings['issuer']));
            $restored = $this->admin->sanitize_settings(['issuer' => $settings['issuer']]);
            $this->assertTrue($restored['authorization_response_iss_parameter_supported']);

            $manual = $this->admin->sanitize_settings(['issuer' => 'https://manual.example.com']);
            $this->assertFalse($manual['authorization_response_iss_parameter_supported']);
            $this->assertFalse(\Secure_OIDC_Login::requires_response_iss($manual, $settings['issuer']));

            $settings = $this->admin->sanitize_settings([
                'issuer' => $settings['issuer'],
                'authorization_response_iss_parameter_supported' => '0',
            ]);
            $this->assertFalse(\Secure_OIDC_Login::requires_response_iss($settings, $settings['issuer']));
            $saved = $this->admin->sanitize_settings(['issuer' => $settings['issuer']]);
            $this->assertFalse($saved['authorization_response_iss_parameter_supported']);
        } finally {
            unset($_POST['_wpnonce']);
            $this->restoreEndpointEnvironment($environment);
        }
    }

    /**
     * @covers Secure_OIDC_Login::requires_response_iss
     */
    public function testOrdinarySaveDoesNotRequireIssWithoutDiscovery(): void
    {
        $_POST['_wpnonce'] = 'valid-nonce';
        $settings = $this->admin->sanitize_settings(['issuer' => 'https://manual.example.com']);
        $this->assertFalse($settings['authorization_response_iss_parameter_supported']);
    }

    /**
     * @covers OIDC_User_Index::get_linked_user_ids
     * @covers OIDC_User_Index::delete_for_all_users
     * @covers OIDC_User_Index::count_users_with_meta
     * @dataProvider resetWithoutLastErrorCases
     */
    public function testIdentityLinkResetWithoutLastError(array $ids, $linkedCount, $sidCount, int|false $expected, array $signedOut): void
    {
        $hadDatabase = array_key_exists('wpdb', $GLOBALS);
        $previous = $GLOBALS['wpdb'] ?? null;
        $this->stubIdentityLinkReset();
        $GLOBALS['wpdb'] = new class($ids, $linkedCount, $sidCount) {
            public string $usermeta = 'site_usermeta';

            public string $options = 'wp_options';

            private ?string $meta_key = null;

            public bool $subject_unlinked = false;

            public $remaining_subjects = null;

            public function __construct(private array $ids, private $linkedCount, private $sidCount) {}

            public function prepare(string $sql, ...$args): string
            {
                $this->meta_key = isset($args[0]) && is_string($args[0]) ? $args[0] : null;
                return $sql;
            }

            public function get_col(string $sql): array
            {
                return 'oidc_subject' === $this->meta_key ? $this->ids : [];
            }

            public function get_var(string $sql)
            {
                if (str_contains($sql, $this->options)) {
                    // Guard live-writer count / generation reads.
                    return '0';
                }
                if ('oidc_subject' === $this->meta_key) {
                    return $this->subject_unlinked ? $this->remaining_subjects : $this->linkedCount;
                }
                if ('oidc_sid_hash' === $this->meta_key) {
                    return $this->sidCount;
                }
                // Token rows are gone independently of the SID outcome.
                return '0';
            }

            public function query(string $sql): int
            {
                return 1;
            }
        };
        $outcome = null;
        $deleted = [];
        \WP_Session_Tokens::reset();
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) use (&$deleted) {
            $deleted[] = $key;
            if ('oidc_subject' === $key) {
                $GLOBALS['wpdb']->subject_unlinked = true;
                $GLOBALS['wpdb']->remaining_subjects = '0';
            }
            return 'oidc_sid_hash' !== $key;
        });

        try {
            $this->assertSame('redirect', $this->runIdentityLinkReset());
            $this->assertSame(['count' => $expected], $outcome);
            $this->assertSame($expected > 0, in_array('oidc_subject', $deleted, true));
            $this->assertSame($signedOut, \WP_Session_Tokens::$destroyed_user_ids);
            if (false === $expected && !$signedOut) {
                $this->assertSame([], $deleted);
            }
        } finally {
            \WP_Session_Tokens::reset();
            if ($hadDatabase) {
                $GLOBALS['wpdb'] = $previous;
            } else {
                unset($GLOBALS['wpdb']);
            }
        }
    }

    public static function resetWithoutLastErrorCases(): array
    {
        return [
            'linked users and no session IDs' => [['1', '7'], '2', '0', 2, [7, 7]],
            'empty site' => [[], 0, 0, 0, []],
            'failed lookup with links remaining' => [[], '1', 0, false, []],
            'unverifiable lookup' => [[], null, 0, false, []],
            'incomplete list' => [['7'], '2', 0, false, []],
            'session IDs remain' => [['1', '7'], '2', 1, false, [7]],
            'failed cleanup verification' => [['1', '7'], '2', false, false, [7]],
        ];
    }

    /**
     * Test reset verifies subject removal rather than delete_metadata()'s return
     * value on drop-ins that do not report last_error.
     *
     * @covers OIDC_User_Index::unlink_all_users
     * @dataProvider unlinkVerificationCases
     */
    public function testIdentityLinkResetVerifiesUnlinkWithoutLastError(bool $deleteResult, $remainingSubjects, int|false $expected): void
    {
        $hadDatabase = array_key_exists('wpdb', $GLOBALS);
        $previous = $GLOBALS['wpdb'] ?? null;
        $this->stubIdentityLinkReset();
        // Deliberately no last_error property: count verification must be used.
        $GLOBALS['wpdb'] = new class($remainingSubjects) {
            public string $usermeta = 'site_usermeta';

            public string $options = 'wp_options';

            private ?string $meta_key = null;

            public bool $subject_unlinked = false;

            public function __construct(private $remainingSubjects) {}

            public function prepare(string $sql, ...$args): string
            {
                $this->meta_key = isset($args[0]) && is_string($args[0]) ? $args[0] : null;
                return $sql;
            }

            public function get_col(string $sql): array
            {
                return 'oidc_subject' === $this->meta_key ? ['1', '7'] : [];
            }

            public function get_var(string $sql)
            {
                if (str_contains($sql, $this->options)) {
                    return '0';
                }
                if ('oidc_subject' === $this->meta_key) {
                    return $this->subject_unlinked ? $this->remainingSubjects : '2';
                }
                return '0';
            }

            public function query(string $sql): int
            {
                return 1;
            }
        };
        $outcome = null;
        \WP_Session_Tokens::reset();
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) use ($deleteResult) {
            if ('oidc_subject' === $key) {
                $GLOBALS['wpdb']->subject_unlinked = true;
                return $deleteResult;
            }
            return true;
        });

        try {
            $this->assertSame('redirect', $this->runIdentityLinkReset());
            $this->assertSame(['count' => $expected], $outcome);
        } finally {
            \WP_Session_Tokens::reset();
            if ($hadDatabase) {
                $GLOBALS['wpdb'] = $previous;
            } else {
                unset($GLOBALS['wpdb']);
            }
        }
    }

    public static function unlinkVerificationCases(): array
    {
        return [
            'false-negative drop-in deletes rows but returns false' => [false, '0', 2],
            'false-positive drop-in returns true but subjects survive' => [true, '2', false],
            'partial deletion leaves subjects' => [true, '1', false],
            'unreadable post-delete count' => [true, null, false],
        ];
    }

    /**
     * Test a permitted, confirmed request signs out the other linked users,
     * resets the links and redirects.
     */
    public function testIdentityLinkResetUnlinksUsers(): void
    {
        $outcome = null;
        $this->stubIdentityLinkReset();
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = [$key, $value];
            return true;
        });
        $GLOBALS['wpdb']->col = ['1', '7', '9'];
        \WP_Session_Tokens::reset();
        // Users must be signed out while they are still linked.
        $signed_out = [];
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) use (&$signed_out) {
            $signed_out[$key] = \WP_Session_Tokens::$destroyed_user_ids;
            if ('oidc_subject' === $key) {
                $GLOBALS['wpdb']->var = '0';
            }
            return true;
        });

        $this->assertSame('redirect', $this->runIdentityLinkReset());
        $this->assertSame(['secure_oidc_identity_links_reset', ['count' => 5]], $outcome);
        $this->assertSame([7, 9, 7, 9], $signed_out['oidc_subject'], 'Both sign-out passes ran before unlinking, for everyone but the current user (1)');
        $this->assertArrayHasKey('oidc_refresh_token', $signed_out);
        $this->assertArrayHasKey('oidc_sid_hash', $signed_out, 'Session IDs of the old provider are forgotten');
    }

    /**
     * Test someone who signs in while the reset runs is signed out before
     * unlinking, and that an interrupted reset can be retried via its links.
     */
    public function testIdentityLinkResetSignsOutUsersWhoSignInMeanwhile(): void
    {
        $this->stubIdentityLinkReset();
        Functions\when('set_transient')->justReturn(true);
        $GLOBALS['wpdb']->col = ['1', '7'];
        \WP_Session_Tokens::reset();
        $signed_out_at_unlink = null;
        $interrupted = false;
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) use (&$signed_out_at_unlink, &$interrupted) {
            if ('oidc_access_token' === $key) {
                // After the first sign-out: user 7 signs in again, user 9 for the first time.
                $GLOBALS['wpdb']->col = ['1', '7', '9'];
            } elseif ('oidc_subject' === $key && !$interrupted) {
                $interrupted = true;
                $signed_out_at_unlink = \WP_Session_Tokens::$destroyed_user_ids;
                // Simulate an interruption as unlinking begins; links remain.
                throw new \RuntimeException('interrupted');
            }
            if ('oidc_subject' === $key) {
                $GLOBALS['wpdb']->var = '0';
            }
            return true;
        });

        $this->assertSame('interrupted', $this->runIdentityLinkReset());
        $this->assertSame([7, 7, 9], $signed_out_at_unlink, 'Both passes already signed out users before unlinking, except the current user (1)');

        // The links were never removed, so running the reset again completes.
        $_POST['_wpnonce'] = 'nonce';
        $this->assertSame('redirect', $this->runIdentityLinkReset());
    }

    public function testResetKeepsLinksWhenSessionRevocationFails(): void
    {
        $this->stubIdentityLinkReset();
        $GLOBALS['wpdb']->col = ['7'];
        \WP_Session_Tokens::$sessions[7] = [['expiration' => time() + 3600]];
        \WP_Session_Tokens::$failed_destroy_user = 7;
        Functions\expect('delete_metadata')->never();
        Functions\expect('set_transient')->once()->with('secure_oidc_identity_links_reset', ['count' => false], \Mockery::type('int'));
        try {
            $this->assertSame('redirect', $this->runIdentityLinkReset());
            $this->assertNotEmpty(\WP_Session_Tokens::get_instance(7)->get_all());
        } finally {
            \WP_Session_Tokens::reset();
        }
    }

    /**
     * Test the reset aborts without touching links when another reset holds the lease.
     */
    public function testIdentityLinkResetAbortsWhenResetLeaseIsContended(): void
    {
        $outcome = null;
        $this->stubIdentityLinkReset();
        $wpdb = new class extends \wpdb {
            public function query($q)
            {
                // INSERT IGNORE finds an existing lease row and the idle/expired
                // claim UPDATE matches no row: another reset is active.
                return 0;
            }
        };
        $wpdb->var = '5';
        $wpdb->col = ['1', '7'];
        $GLOBALS['wpdb'] = $wpdb;
        \WP_Session_Tokens::reset();
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        Functions\expect('delete_metadata')->never();

        $this->assertSame('redirect', $this->runIdentityLinkReset());
        $this->assertSame(['count' => false], $outcome);
        $this->assertSame([], \WP_Session_Tokens::$destroyed_user_ids);
    }

    /**
     * Test losing reset ownership during cleanup aborts before unlinking and releases in finally.
     */
    #[\PHPUnit\Framework\Attributes\TestWith([['1', '7']])]
    #[\PHPUnit\Framework\Attributes\TestWith([['1']])]
    public function testIdentityLinkResetAbortsBeforeUnlinkWhenOwnershipIsLost(array $ids): void
    {
        $outcome = null;
        $deleted = [];
        $this->stubIdentityLinkReset();
        $wpdb = new class extends \wpdb {
            public bool $lose_lease = false;

            public int $updates_after_loss = 0;

            public function query($q)
            {
                if ($this->lose_lease && str_contains($q, 'AND option_value = %s')) {
                    $this->updates_after_loss++;
                    $this->queries[] = $q;
                    return 0;
                }
                return parent::query($q);
            }
        };
        $wpdb->var = '5';
        $wpdb->col = $ids;
        $GLOBALS['wpdb'] = $wpdb;
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) use (&$deleted, $wpdb) {
            $deleted[] = $key;
            if ('oidc_sid_hash' === $key) {
                // Ownership is lost after the first revocation pass completes.
                $wpdb->lose_lease = true;
            }
            return true;
        });

        $this->assertSame('redirect', $this->runIdentityLinkReset());
        $this->assertSame(['count' => false], $outcome);
        $this->assertNotContains('oidc_subject', $deleted);
        $this->assertGreaterThanOrEqual(2, $wpdb->updates_after_loss, 'Lease renewal failed and end_reset still released the lease');
    }

    /**
     * Test admin outcome when releasing the reset lease fails transiently or persistently.
     */
    #[\PHPUnit\Framework\Attributes\TestWith([1, 5, 2])]
    #[\PHPUnit\Framework\Attributes\TestWith([2, false, 2])]
    public function testIdentityLinkResetReportsReleaseFailure(int $releaseFailures, int|false $expectedCount, int $expectedReleaseAttempts): void
    {
        $outcome = null;
        $this->stubIdentityLinkReset();
        $wpdb = new class extends \wpdb {
            public int $release_failures = 0;

            public int $release_attempts = 0;

            /** @var array<int, string> */
            public array $release_old_values = [];

            public function query($q)
            {
                if (str_contains($q, 'AND option_value = %s')
                    && !str_starts_with((string) ($this->last_args[0] ?? ''), 'reset:')) {
                    $this->release_attempts++;
                    $this->release_old_values[] = (string) ($this->last_args[2] ?? '');
                    if ($this->release_failures > 0) {
                        --$this->release_failures;
                        return false;
                    }
                }
                return parent::query($q);
            }
        };
        $wpdb->var = '5';
        $wpdb->col = ['1', '7'];
        $wpdb->release_failures = $releaseFailures;
        $GLOBALS['wpdb'] = $wpdb;
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) {
            if ('oidc_subject' === $key) {
                $GLOBALS['wpdb']->var = '0';
            }
            return true;
        });

        $this->assertSame('redirect', $this->runIdentityLinkReset());
        $this->assertSame(['count' => $expectedCount], $outcome);
        $this->assertSame($expectedReleaseAttempts, $wpdb->release_attempts);
        $this->assertCount(1, array_unique($wpdb->release_old_values), 'Release retry compares the exact same owned claim');
        $this->assertStringStartsWith('reset:', $wpdb->release_old_values[0]);
    }

    /**
     * Test links are kept, and failure reported, when stored data cannot be deleted.
     *
     * @dataProvider resetCleanupKeys
     */
    public function testIdentityLinkResetStopsWhenCleanupFails(string $failing_key): void
    {
        $outcome = null;
        $deleted = [];
        $this->stubIdentityLinkReset();
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        $GLOBALS['wpdb']->col = ['1', '7'];
        Functions\when('delete_metadata')->alias(function ($type, $id, $key) use (&$deleted, $failing_key) {
            $deleted[] = $key;
            $GLOBALS['wpdb']->last_error = $key === $failing_key ? 'server has gone away' : '';
            return $key !== $failing_key;
        });

        $this->assertSame('redirect', $this->runIdentityLinkReset());
        $this->assertSame(['count' => false], $outcome);
        $this->assertNotContains('oidc_subject', $deleted);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function resetCleanupKeys(): array
    {
        return ['tokens' => ['oidc_id_token'], 'session IDs' => ['oidc_sid_hash']];
    }

    /**
     * Test nothing is unlinked when the linked accounts cannot be read.
     */
    public function testIdentityLinkResetStopsWhenLinkedUsersCannotBeRead(): void
    {
        $outcome = null;
        $this->stubIdentityLinkReset();
        Functions\when('set_transient')->alias(function ($key, $value) use (&$outcome) {
            $outcome = $value;
            return true;
        });
        $GLOBALS['wpdb']->last_error = 'server has gone away';
        Functions\expect('delete_metadata')->never();

        $this->assertSame('redirect', $this->runIdentityLinkReset());
        $this->assertSame(['count' => false], $outcome);
    }

    /**
     * Test a request with an invalid nonce changes nothing.
     */
    public function testIdentityLinkResetRequiresNonce(): void
    {
        $this->stubIdentityLinkReset();
        Functions\when('wp_verify_nonce')->justReturn(false);
        Functions\expect('delete_metadata')->never();

        $this->assertSame('denied', $this->runIdentityLinkReset());
    }

    /**
     * Test site administrators cannot reset links on multisite, where user
     * meta is shared with super admins and every other site.
     */
    public function testIdentityLinkResetNeedsNetworkAdminOnMultisite(): void
    {
        $this->stubIdentityLinkReset();
        Functions\when('is_multisite')->justReturn(true);
        Functions\when('current_user_can')->alias(fn($cap) => 'manage_options' === $cap);
        Functions\expect('delete_metadata')->never();

        $this->assertSame('denied', $this->runIdentityLinkReset());
        $this->assertStringNotContainsString('Reset Identity Links', $this->renderSettingsPage());
    }

    /**
     * Test the settings page shows the button, disabled when nothing is linked.
     */
    public function testSettingsPageShowsIdentityLinkReset(): void
    {
        $this->stubIdentityLinkReset();

        $html = $this->renderSettingsPage();
        $this->assertStringContainsString('value="secure_oidc_reset_identity_links"', $html);
        $this->assertStringContainsString('<strong>5</strong>', $html);
        $this->assertStringNotContainsString(' disabled>', $html);

        $GLOBALS['wpdb']->var = '0';
        $this->assertStringContainsString(' disabled>', $this->renderSettingsPage());
    }

    /**
     * Test the notice after a reset reports success or failure.
     */
    public function testAdminNoticesReportIdentityLinkReset(): void
    {
        $this->stubIdentityLinkReset();
        Functions\when('delete_transient')->justReturn(true);
        $_GET['page'] = 'secure-oidc-login';

        foreach ([5 => 'notice-success', 0 => 'notice-success', -1 => 'notice-error'] as $count => $class) {
            Functions\when('get_transient')->alias(
                fn($key) => 'secure_oidc_identity_links_reset' === $key ? ['count' => $count < 0 ? false : $count] : false
            );
            ob_start();
            $this->admin->admin_notices();
            $this->assertStringContainsString($class, (string) ob_get_clean());
        }

        unset($_GET['page']);
    }

    /**
     * Stub the environment for the identity link reset, with 5 linked users.
     */
    private function stubIdentityLinkReset(): void
    {
        Functions\when('wp_cache_delete_multiple')->justReturn([]);
        $GLOBALS['wpdb'] = new \wpdb();
        $GLOBALS['wpdb']->var = '5';
        $_POST['_wpnonce'] = 'nonce';
        Functions\stubs([
            'is_multisite' => false,
            'get_current_user_id' => 1,
            'number_format_i18n' => static fn($number) => (string) $number,
            'admin_url' => static fn($path = '') => 'https://example.com/wp-admin/' . $path,
            'wp_nonce_field' => null,
        ]);
        Functions\when('submit_button')->justReturn(null);
        // Throw where WordPress would end the request.
        Functions\when('wp_die')->alias(fn() => throw new \RuntimeException('denied'));
        Functions\when('wp_safe_redirect')->alias(fn() => throw new \RuntimeException('redirect'));
    }

    /**
     * Run the reset handler and report how the request ended.
     */
    private function runIdentityLinkReset(): string
    {
        try {
            $this->admin->handle_identity_link_reset();
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        } finally {
            unset($_POST['_wpnonce']);
        }
        return 'returned';
    }

    /**
     * Render the settings page to a string.
     */
    private function renderSettingsPage(): string
    {
        ob_start();
        $this->admin->render_settings_page();
        return (string) ob_get_clean();
    }
}
