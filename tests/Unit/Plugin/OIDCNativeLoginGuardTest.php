<?php
/**
 * Tests for OIDC_Native_Login_Guard class.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use OIDC_Native_Login_Guard;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;
use WP_User;

/**
 * Tests for which logins may proceed while native login is disabled.
 *
 * @covers OIDC_Native_Login_Guard
 */
class OIDCNativeLoginGuardTest extends OIDCTestCase
{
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
