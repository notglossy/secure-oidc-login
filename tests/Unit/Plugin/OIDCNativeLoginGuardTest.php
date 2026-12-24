<?php
/**
 * Tests for OIDC_Native_Login_Guard class.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use Brain\Monkey\Functions;
use OIDC_Native_Login_Guard;
use ReflectionClass;
use SecureOIDCLogin\Tests\OIDCTestCase;
use Secure_OIDC_Login;
use WP_Error;
use WP_User;

/**
 * Tests for which logins may proceed while native login is disabled.
 *
 * @covers OIDC_Native_Login_Guard
 */
class OIDCNativeLoginGuardTest extends OIDCTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_AUTHORIZATION_ENDPOINT');
        putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN');
        putenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS');
        unset($_GET['native'], $_POST['native']);
    }

    protected function tearDown(): void
    {
        putenv('SECURE_OIDC_CLIENT_ID');
        putenv('SECURE_OIDC_AUTHORIZATION_ENDPOINT');
        putenv('SECURE_OIDC_LOGIN_BUTTON_TEXT');
        putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN');
        putenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS');
        unset($_GET['native'], $_POST['native']);
        parent::tearDown();
    }

    /**
     * Test a user authenticated by an application password is let through.
     */
    public function testApplicationPasswordIsAllowed(): void
    {
        $guard = new OIDC_Native_Login_Guard();
        $user = new WP_User(7, 'api-client');

        $guard->record_application_password($user);

        $this->assertSame($user, $guard->authorize($user));
    }

    /**
     * Test a user authenticated by their normal password is blocked.
     *
     * Regression test for #102: this must hold for API requests too, so the
     * guard deliberately does not look at the request type.
     */
    public function testNormalPasswordIsBlocked(): void
    {
        $guard = new OIDC_Native_Login_Guard();

        $this->assertBlocked($guard->authorize(new WP_User(7, 'admin')));
    }

    /**
     * Test one user's application password does not vouch for another user.
     */
    public function testApplicationPasswordOfAnotherUserIsBlocked(): void
    {
        $guard = new OIDC_Native_Login_Guard();
        $guard->record_application_password(new WP_User(7, 'api-client'));

        $this->assertBlocked($guard->authorize(new WP_User(1, 'admin')));
    }

    /**
     * Test the confirmation covers a single attempt, not the whole request.
     */
    public function testApplicationPasswordConfirmationIsSingleUse(): void
    {
        $guard = new OIDC_Native_Login_Guard();
        $user = new WP_User(7, 'api-client');
        $guard->record_application_password($user);
        $guard->authorize($user);

        $this->assertBlocked($guard->authorize($user));
    }

    /**
     * Test right and wrong passwords cannot be told apart from the result.
     */
    public function testCorrectAndIncorrectPasswordsGetTheSameError(): void
    {
        $guard = new OIDC_Native_Login_Guard();

        $correct = $guard->authorize(new WP_User(1, 'admin'));
        $incorrect = $guard->authorize(new WP_Error('incorrect_password', 'The password you entered is incorrect.'));
        $unknown = $guard->authorize(null);

        $this->assertBlocked($correct);
        $this->assertEquals($correct, $incorrect);
        $this->assertEquals($correct, $unknown);
    }

    /**
     * Test configured OIDC-only mode denies a normal password login.
     */
    public function testConfiguredOIDCOnlyModeBlocksPasswordAuthentication(): void
    {
        $this->stubLoginOptions([
            'disable_native_login'   => true,
            'client_id'              => 'client-id',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
        ]);
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->assertBlocked($plugin->block_native_authentication($user, 'admin', 'password'));
    }

    public function testEnvironmentOnlyProviderBlocksPasswordAuthentication(): void
    {
        $this->configureEnvironmentOnlyProvider();
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->assertBlocked($plugin->block_native_authentication($user, 'admin', 'password'));
    }

    public function testEnvironmentOnlyProviderReplacesNativeLoginWithSSO(): void
    {
        $this->configureEnvironmentOnlyProvider();
        putenv('SECURE_OIDC_LOGIN_BUTTON_TEXT=Company sign-in');
        Functions\when('wp_login_url')->justReturn('https://example.com/wp-login.php');
        Functions\when('add_query_arg')->justReturn('https://example.com/wp-login.php?oidc_login=1');
        $plugin = $this->createPlugin();

        $this->expectOutputRegex('/#loginform input.*display:\s*none.*<a href="[^"]+oidc_login=1"[^>]*>\s*Company sign-in/s');
        $plugin->hide_native_login_form();
        $plugin->add_login_button();
    }

    public function testEnvironmentOnlyProviderHonorsEmergencyBypass(): void
    {
        $this->configureEnvironmentOnlyProvider();
        putenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS=true');
        $_GET['native'] = '1';
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->expectOutputString('');
        $plugin->hide_native_login_form();
        $this->assertSame($user, $plugin->block_native_authentication($user, 'admin', 'password'));
    }

    public function testMissingOptionWithoutProviderKeepsNativeLoginAvailable(): void
    {
        Functions\when('get_option')->justReturn(false);
        putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN=true');
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->expectOutputString('');
        $plugin->hide_native_login_form();
        $plugin->add_login_button();
        $this->assertSame($user, $plugin->block_native_authentication($user, 'admin', 'password'));
    }

    public function testPartialStoredSettingsWithoutEndpointsKeepNativeLoginAvailable(): void
    {
        $this->stubLoginOptions([
            'disable_native_login' => true,
            'client_id' => 'client-only',
        ]);
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->expectOutputString('');
        $plugin->hide_native_login_form();
        $plugin->add_login_button();
        $this->assertSame($user, $plugin->block_native_authentication($user, 'admin', 'password'));
    }

    private function configureEnvironmentOnlyProvider(): void
    {
        Functions\when('get_option')->justReturn(false);
        putenv('SECURE_OIDC_DISABLE_NATIVE_LOGIN=true');
        putenv('SECURE_OIDC_CLIENT_ID=client-id');
        putenv('SECURE_OIDC_AUTHORIZATION_ENDPOINT=https://idp.example.com/authorize');
    }

    /**
     * Test the environment-controlled emergency bypass permits native login.
     */
    public function testEmergencyBypassAllowsPasswordAuthentication(): void
    {
        $this->stubLoginOptions([
            'disable_native_login'   => true,
            'client_id'              => 'client-id',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
        ]);
        putenv('SECURE_OIDC_ENABLE_EMERGENCY_BYPASS=true');
        $_GET['native'] = '1';
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->assertSame($user, $plugin->block_native_authentication($user, 'admin', 'password'));
    }

    /**
     * Test native login remains available when OIDC is not configured.
     */
    public function testUnconfiguredOIDCAllowsPasswordAuthentication(): void
    {
        $this->stubLoginOptions(['disable_native_login' => true]);
        $plugin = $this->createPlugin();
        $user = new WP_User(7, 'admin');

        $this->assertSame($user, $plugin->block_native_authentication($user, 'admin', 'password'));
    }

    /**
     * @param array<string,mixed> $options Plugin options.
     */
    private function stubLoginOptions(array $options): void
    {
        Functions\when('get_option')->justReturn($options);
    }

    private function createPlugin(): Secure_OIDC_Login
    {
        $reflection = new ReflectionClass(Secure_OIDC_Login::class);
        $plugin = $reflection->newInstanceWithoutConstructor();
        $guard = $reflection->getProperty('native_login_guard');
        $guard->setValue($plugin, new OIDC_Native_Login_Guard());

        return $plugin;
    }

    /**
     * Assert the result is the generic "native login disabled" error.
     *
     * @param mixed $result The guard result.
     */
    private function assertBlocked($result): void
    {
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_native_login_disabled', $result->get_error_code());
    }
}
