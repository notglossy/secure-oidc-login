<?php
/**
 * Tests for OIDC_User_Handler class.
 *
 * @package SecureOIDCLogin\Tests\Unit\User
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\User;

use Brain\Monkey\Functions;
use OIDC_User_Handler;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;
use WP_User;

/**
 * Tests for the OIDC_User_Handler class.
 *
 * @covers OIDC_User_Handler
 */
class OIDCUserHandlerTest extends OIDCTestCase
{
    private OIDC_User_Handler $handler;

    /**
     * Set up test environment.
     */
    protected function setUp(): void
    {
        parent::setUp();

        // Stub WordPress functions used by OIDC_User_Handler
        Functions\stubs([
            'get_option' => static fn($option, $default = []) => [
                'create_users' => true,
                'require_verified_email' => true,
                'default_role' => 'subscriber',
                'username_claim' => 'preferred_username',
                'email_claim' => 'email',
                'first_name_claim' => 'given_name',
                'last_name_claim' => 'family_name',
                'allowed_email_domains' => '',
            ],
            'get_users' => static fn($args) => [],
            'get_user_by' => static fn($field, $value) => false,
            'get_user_meta' => static fn($user_id, $key, $single = false) => $single ? '' : [],
            'update_user_meta' => static fn($user_id, $key, $value) => true,
            'delete_user_meta' => static fn($user_id, $key) => true,
            'wp_insert_user' => static fn($userdata) => 1,
            'wp_update_user' => static fn($userdata) => $userdata['ID'],
            'wp_generate_password' => static fn($length, $special, $extra_special) => 'random-password-123',
            'get_role' => static fn($role) => $role === 'subscriber' ? new \stdClass() : null,
            'do_action' => null,
            'apply_filters' => static fn($tag, $value) => $value,
            'username_exists' => static fn($username) => false,
        ]);

        $this->handler = new OIDC_User_Handler();
    }

    /**
     * Test get_or_create_user returns error when sub claim is missing.
     */
    public function testGetOrCreateUserReturnsErrorWhenSubMissing(): void
    {
        $claims = $this->getSampleClaims();
        unset($claims['sub']);

        $result = $this->handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('subject', $result->get_error_message());
        $this->assertSame('missing_subject', $result->get_error_data()['reason'] ?? null);
    }

    /**
     * Test get_or_create_user returns error when email not verified and required.
     */
    public function testGetOrCreateUserReturnsErrorWhenEmailNotVerified(): void
    {
        $claims = $this->getSampleClaims();
        $claims['email_verified'] = false;

        // Make sure no existing user is found by subject
        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);

        $result = $this->handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('email address not verified', $result->get_error_message());
    }

    /**
     * Test get_or_create_user returns error when email domain not allowed.
     */
    public function testGetOrCreateUserReturnsErrorWhenEmailDomainNotAllowed(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => 'allowed.com,other.com',
        ]);

        $claims = $this->getSampleClaims();
        $claims['email'] = 'user@notallowed.com';
        $claims['email_verified'] = true;

        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('not authorized', $result->get_error_message());
    }

    public function testUnverifiedEmailDoesNotRevealBlockedDomain(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => 'example.com',
        ]);
        Functions\expect('get_users')->never();
        Functions\expect('get_user_by')->never();
        Functions\expect('update_user_meta')->never();
        Functions\expect('wp_update_user')->never();
        Functions\expect('wp_insert_user')->never();

        $claims = $this->getSampleClaims();
        $claims['email'] = 'user@blocked.test';
        $claims['email_verified'] = false;

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertStringContainsString('email address not verified', $result->get_error_message());
        $this->assertSame('email_unverified', $result->get_error_data()['reason'] ?? null);
        $this->assertStringNotContainsString('blocked.test', $result->get_error_message());
    }

    /**
     * Linked users must pass the domain policy before subject lookup or writes.
     *
     * @dataProvider linkedUserDomainProvider
     */
    public function testLinkedUserDomainPolicy(string $allowedDomains, string $email, bool $accepted): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => $allowedDomains,
        ]);

        $claims = $this->getSampleClaims();
        $claims['email'] = $email;

        if ($accepted) {
            $this->fakeUserMeta([
                42 => [
                    'oidc_subject' => $claims['sub'],
                    'oidc_issuer' => $claims['iss'],
                ],
            ]);
        } else {
            Functions\expect('get_users')->never();
            Functions\expect('update_user_meta')->never();
            Functions\expect('wp_update_user')->never();
        }

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        if ($accepted) {
            $this->assertInstanceOf(WP_User::class, $result);
            $this->assertSame(42, $result->ID);
        } else {
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_domain_not_allowed', $result->get_error_code());
        }
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function linkedUserDomainProvider(): array
    {
        return [
            'exact domain allowed' => ['example.com', 'user@example.com', true],
            'exact domain blocked' => ['example.com', 'user@other.com', false],
            'wildcard subdomain allowed' => ['*.example.com', 'user@sub.example.com', true],
            'wildcard unrelated domain blocked' => ['*.example.com', 'user@other.com', false],
        ];
    }

    /**
     * A missing email cannot satisfy a configured domain allowlist.
     */
    public function testLinkedUserWithMissingEmailIsDeniedWhenDomainsConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => 'example.com',
        ]);
        Functions\expect('get_users')->never();
        Functions\expect('update_user_meta')->never();
        Functions\expect('wp_update_user')->never();

        $claims = $this->getSampleClaims();
        unset($claims['email']);

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_domain_not_allowed', $result->get_error_code());
    }

    /**
     * Without a domain allowlist, existing linked users may still omit email.
     */
    public function testLinkedUserWithMissingEmailIsAllowedWithoutDomainAllowlist(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => '',
        ]);

        $claims = $this->getSampleClaims();
        unset($claims['email']);
        $this->fakeUserMeta([
            42 => [
                'oidc_subject' => $claims['sub'],
                'oidc_issuer' => $claims['iss'],
            ],
        ]);

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_User::class, $result);
        $this->assertSame(42, $result->ID);
    }

    /**
     * A configured domain allowlist requires verified email even for linked users.
     *
     * @dataProvider linkedUserVerifiedEmailProvider
     */
    public function testLinkedUserVerifiedEmailPolicy(bool $required, bool $allowlistConfigured, bool $allowed): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => $required,
            'allowed_email_domains' => $allowlistConfigured ? 'example.com' : '',
        ]);

        $claims = $this->getSampleClaims();
        $claims['email_verified'] = false;

        if ($allowed) {
            $this->fakeUserMeta([
                42 => [
                    'oidc_subject' => $claims['sub'],
                    'oidc_issuer' => $claims['iss'],
                ],
            ]);
        } else {
            Functions\expect('get_users')->never();
            Functions\expect('get_user_by')->never();
            Functions\expect('update_user_meta')->never();
            Functions\expect('wp_update_user')->never();
        }

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        if ($allowed) {
            $this->assertInstanceOf(WP_User::class, $result);
            $this->assertSame(42, $result->ID);
        } else {
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_error', $result->get_error_code());
            $this->assertStringContainsString('email address not verified', $result->get_error_message());
        }
    }

    /**
     * @return array<string, array{bool, bool, bool}>
     */
    public static function linkedUserVerifiedEmailProvider(): array
    {
        return [
            'allowlist configured and verification required' => [true, true, false],
            'allowlist configured and verification disabled' => [false, true, true],
            'no allowlist and verification required' => [true, false, true],
            'no allowlist and verification disabled' => [false, false, true],
        ];
    }

    /**
     * Test get_or_create_user returns error when user creation disabled and user not found.
     */
    public function testGetOrCreateUserReturnsErrorWhenCreationDisabled(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => false,
            'require_verified_email' => true,
            'allowed_email_domains' => '',
        ]);

        $claims = $this->getSampleClaims();
        $claims['email_verified'] = true;

        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('user creation is disabled', $result->get_error_message());
        $this->assertSame('creation_disabled', $result->get_error_data()['reason'] ?? null);
    }

    /**
     * Test is_email_domain_allowed returns true when no domains configured.
     */
    public function testIsEmailDomainAllowedReturnsTrueWhenNoDomains(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => '',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@anydomain.com'));
    }

    /**
     * Test is_email_domain_allowed returns true for exact domain match.
     */
    public function testIsEmailDomainAllowedReturnsTrueForExactMatch(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'example.com,test.org',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
        $this->assertTrue($reflection->invoke($handler, 'user@test.org'));
    }

    /**
     * Test is_email_domain_allowed returns false for non-matching domain.
     */
    public function testIsEmailDomainAllowedReturnsFalseForNonMatch(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'example.com,test.org',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($handler, 'user@notallowed.com'));
    }

    /**
     * Test is_email_domain_allowed supports wildcard subdomains.
     */
    public function testIsEmailDomainAllowedSupportsWildcardSubdomains(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => '*.example.com',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        // Base domain should match
        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
        // Subdomain should match
        $this->assertTrue($reflection->invoke($handler, 'user@sub.example.com'));
        // Deep subdomain should match
        $this->assertTrue($reflection->invoke($handler, 'user@deep.sub.example.com'));
        // Different domain should not match
        $this->assertFalse($reflection->invoke($handler, 'user@other.com'));
    }

    /**
     * Test is_email_domain_allowed is case insensitive.
     */
    public function testIsEmailDomainAllowedIsCaseInsensitive(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'EXAMPLE.COM',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
        $this->assertTrue($reflection->invoke($handler, 'user@EXAMPLE.COM'));
        $this->assertTrue($reflection->invoke($handler, 'user@Example.Com'));
    }

    /**
     * Test is_email_domain_allowed returns false for invalid email.
     */
    public function testIsEmailDomainAllowedReturnsFalseForInvalidEmail(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'example.com',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($handler, 'invalid-email'));
        $this->assertFalse($reflection->invoke($handler, ''));
    }

    /**
     * Test is_email_verified returns true for boolean true.
     */
    public function testIsEmailVerifiedReturnsTrueForBooleanTrue(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => true]));
    }

    /**
     * Test is_email_verified returns false for boolean false.
     */
    public function testIsEmailVerifiedReturnsFalseForBooleanFalse(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => false]));
    }

    /**
     * Test is_email_verified returns true for string "true".
     */
    public function testIsEmailVerifiedReturnsTrueForStringTrue(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => 'true']));
        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => 'TRUE']));
        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => '1']));
    }

    /**
     * Test is_email_verified returns false for string "false".
     */
    public function testIsEmailVerifiedReturnsFalseForStringFalse(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => 'false']));
        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => '0']));
    }

    /**
     * Test is_email_verified returns true for integer 1.
     */
    public function testIsEmailVerifiedReturnsTrueForIntegerOne(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => 1]));
    }

    /**
     * Test is_email_verified returns false for integer 0.
     */
    public function testIsEmailVerifiedReturnsFalseForIntegerZero(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => 0]));
    }

    /**
     * Test is_email_verified returns false when claim missing.
     */
    public function testIsEmailVerifiedReturnsFalseWhenMissing(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, []));
    }

    /**
     * Test generate_username uses preferred_username claim.
     */
    public function testGenerateUsernameUsesPreferredUsername(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_username');
        $reflection->setAccessible(true);

        $claims = ['preferred_username' => 'johndoe'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('johndoe', $result);
    }

    /**
     * Test generate_username falls back to email prefix.
     */
    public function testGenerateUsernameFallsBackToEmailPrefix(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_username');
        $reflection->setAccessible(true);

        $claims = ['email' => 'john.doe@example.com'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('john.doe', $result);
    }

    /**
     * Test generate_username falls back to sub when no email.
     */
    public function testGenerateUsernameFallsBackToSub(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_username');
        $reflection->setAccessible(true);

        $claims = ['sub' => 'user123abc'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('user_user123a', $result);
    }

    /**
     * Test generate_display_name uses first and last name.
     */
    public function testGenerateDisplayNameUsesFirstAndLastName(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_display_name');
        $reflection->setAccessible(true);

        $claims = [
            'given_name' => 'John',
            'family_name' => 'Doe',
        ];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('John Doe', $result);
    }

    /**
     * Test generate_display_name uses name claim when first/last not available.
     */
    public function testGenerateDisplayNameUsesNameClaim(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_display_name');
        $reflection->setAccessible(true);

        $claims = ['name' => 'John William Doe'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('John William Doe', $result);
    }

    /**
     * Test ensure_unique_username adds suffix when username exists.
     */
    public function testEnsureUniqueUsernameAddsSuffix(): void
    {
        $callCount = 0;
        Functions\when('username_exists')->alias(function ($username) use (&$callCount) {
            $callCount++;
            // First check returns true (username exists), second returns false
            return $callCount === 1;
        });

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'ensure_unique_username');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->handler, 'johndoe');

        $this->assertSame('johndoe_1', $result);
    }

    /**
     * Test get_or_create_user finds existing user by OIDC subject.
     */
    public function testGetOrCreateUserFindsExistingUserBySubject(): void
    {
        $claims = $this->getSampleClaims();

        // Mock existing user, found via the indexed subject lookup and
        // confirmed by the authoritative oidc_subject row.
        $existingUser = new WP_User(42, 'existinguser', 'existing@example.com');

        Functions\when('get_users')->justReturn([$existingUser]);
        Functions\when('get_user_meta')->alias(function($user_id, $key, $single = false) use ($claims) {
            return $key === 'oidc_subject' ? $claims['sub'] : [];
        });
        Functions\when('get_user_by')->alias(function($field, $value) use ($existingUser) {
            return $field === 'ID' && $value === 42 ? $existingUser : false;
        });

        $result = $this->handler->get_or_create_user($claims);

        $this->assertSame($existingUser, $result);
    }

    /**
     * Test get_or_create_user links existing WordPress user by email.
     */
    public function testGetOrCreateUserLinksExistingUserByEmail(): void
    {
        $claims = $this->getSampleClaims();
        $claims['email_verified'] = true;

        // Mock: no user found by subject
        Functions\when('get_users')->justReturn([]);

        // Mock: existing user found by email
        $existingUser = new WP_User(99, 'testuser', $claims['email']);

        Functions\when('get_user_by')->alias(function($field, $value) use ($existingUser, $claims) {
            if ($field === 'email' && $value === $claims['email']) {
                return $existingUser;
            }
            if ($field === 'ID' && $value === 99) {
                return $existingUser;
            }
            return false;
        });

        $result = $this->handler->get_or_create_user($claims);

        $this->assertSame($existingUser, $result);
    }

    /**
     * Test get_or_create_user creates new user successfully.
     */
    public function testGetOrCreateUserCreatesNewUserSuccessfully(): void
    {
        $claims = $this->getSampleClaims();
        $claims['email_verified'] = true;

        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->alias(function($field, $value) {
            if ($field === 'ID' && $value === 1) {
                return new WP_User(1, 'newuser', 'test@example.com');
            }
            return false;
        });
        Functions\when('is_email')->justReturn(true);
        Functions\when('sanitize_user')->alias(fn($username) => $username);

        $result = $this->handler->get_or_create_user($claims);

        $this->assertIsObject($result);
        $this->assertSame(1, $result->ID);
    }

    /**
     * Account creation must succeed when oidc_created is already stored.
     */
    public function testGetOrCreateUserSucceedsWhenOidcCreatedFlagUnchanged(): void
    {
        $claims = $this->getSampleClaims();
        $claims['email_verified'] = true;

        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->alias(function($field, $value) {
            if ($field === 'ID' && $value === 1) {
                return new WP_User(1, 'newuser', 'test@example.com');
            }
            return false;
        });

        // update_user_meta() reports false (nothing to write) ...
        Functions\when('update_user_meta')->justReturn(false);
        // ... but every value is already stored, so all of them read back successfully.
        Functions\when('get_user_meta')->alias(function($user_id, $key, $single = false) use ($claims) {
            if ($key === 'oidc_subject') {
                return $single ? $claims['sub'] : [$claims['sub']];
            }
            if ($key === 'oidc_issuer') {
                return $claims['iss'];
            }
            if ($key === 'oidc_created') {
                return $single ? '1' : ['1'];
            }
            return $single ? '' : [];
        });

        $result = $this->handler->get_or_create_user($claims);

        $this->assertIsObject($result);
        $this->assertSame(1, $result->ID);
    }

    /**
     * Test get_or_create_user merges userinfo with id_token_claims.
     */
    public function testGetOrCreateUserMergesUserinfoWithIdTokenClaims(): void
    {
        $idTokenClaims = [
            'sub' => 'user123',
            'email' => 'old@example.com',
            'email_verified' => true,
        ];

        $userinfo = [
            'sub' => 'user123',
            'email' => 'new@example.com',
            'email_verified' => true,
            'name' => 'Updated Name',
        ];

        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->alias(function($field, $value) {
            if ($field === 'ID' && $value === 1) {
                return new WP_User(1, 'mergeduser', 'new@example.com');
            }
            return false;
        });
        Functions\when('is_email')->justReturn(true);
        Functions\when('sanitize_user')->alias(fn($username) => $username);

        // Userinfo email should take precedence
        $result = $this->handler->get_or_create_user($idTokenClaims, $userinfo);

        $this->assertInstanceOf(WP_User::class, $result);
    }

    /**
     * Test get_or_create_user rejects authentication when sub claim differs between ID token and UserInfo.
     *
     * Per OIDC Core spec §5.3.4, the sub in UserInfo MUST match the sub in the ID token.
     */
    public function testGetOrCreateUserRejectsSubClaimMismatch(): void
    {
        $idTokenClaims = [
            'sub' => 'legitimate-user-123',
            'email' => 'user@example.com',
            'email_verified' => true,
        ];

        $userinfo = [
            'sub' => 'attacker-user-456',
            'email' => 'user@example.com',
        ];

        $result = $this->handler->get_or_create_user($idTokenClaims, $userinfo);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_sub_mismatch', $result->get_error_code());
        $this->assertStringContainsString('mismatch', $result->get_error_message());
    }

    /**
     * Test get_or_create_user succeeds when sub claim matches between ID token and UserInfo.
     */
    public function testGetOrCreateUserAllowsMatchingSubInUserinfo(): void
    {
        $idTokenClaims = [
            'sub' => 'user-123-abc',
            'email' => 'old@example.com',
            'email_verified' => true,
        ];

        $userinfo = [
            'sub' => 'user-123-abc',
            'email' => 'new@example.com',
            'email_verified' => true,
            'name' => 'Updated Name',
        ];

        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->alias(function($field, $value) {
            if ($field === 'ID' && $value === 1) {
                return new WP_User(1, 'matchingsubuser', 'new@example.com');
            }
            return false;
        });
        Functions\when('is_email')->justReturn(true);
        Functions\when('sanitize_user')->alias(fn($username) => $username);

        $result = $this->handler->get_or_create_user($idTokenClaims, $userinfo);

        $this->assertIsObject($result);
        $this->assertNotInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test get_or_create_user rejects a UserInfo response without a sub claim.
     *
     * Per OIDC Core spec §5.3.2, sub is REQUIRED in the UserInfo response.
     */
    public function testGetOrCreateUserRejectsUserinfoWithoutSub(): void
    {
        $idTokenClaims = [
            'sub' => 'user-123-abc',
            'email' => 'user@example.com',
            'email_verified' => true,
        ];

        $result = $this->handler->get_or_create_user($idTokenClaims, ['email' => 'user@example.com']);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_sub_mismatch', $result->get_error_code());
    }

    /**
     * Test email_verified only applies to the address it was issued with (#104).
     *
     * @dataProvider emailVerifiedSourceProvider
     *
     * @param array<string, mixed> $idToken  Email claims in the ID token.
     * @param array<string, mixed> $userinfo Email claims in the UserInfo response.
     * @param bool                 $accepted Whether the login should succeed.
     */
    public function testEmailVerifiedIsTakenFromTheSourceOfTheEmail(array $idToken, array $userinfo, bool $accepted): void
    {
        $sub = ['sub' => 'user-123-abc'];
        Functions\when('get_user_by')->alias(
            fn($field, $value) => $field === 'ID' ? new WP_User(1, 'newuser') : false
        );

        $result = $this->handler->get_or_create_user($sub + $idToken, $sub + $userinfo);

        if ($accepted) {
            $this->assertInstanceOf(WP_User::class, $result);
        } else {
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertStringContainsString('not verified', $result->get_error_message());
        }
    }

    /**
     * Combinations of email and email_verified across the two sources.
     *
     * @return array<string, array{array<string, mixed>, array<string, mixed>, bool}>
     */
    public static function emailVerifiedSourceProvider(): array
    {
        $verified = ['email' => 'me@example.com', 'email_verified' => true];

        return [
            'different userinfo email, no flag' => [$verified, ['email' => 'admin@example.com'], false],
            'different userinfo email, own flag' => [$verified, ['email' => 'new@example.com', 'email_verified' => true], true],
            'same userinfo email, no flag' => [$verified, ['email' => 'Me@example.com'], true],
            'same userinfo email, flagged false' => [$verified, ['email' => 'me@example.com', 'email_verified' => false], false],
            'userinfo without email' => [$verified, ['name' => 'Me'], true],
            'userinfo flag without email' => [['email' => 'me@example.com'], ['email_verified' => true], false],
        ];
    }

    /**
     * Test an account linked to one subject is not relinked to another (#104).
     */
    public function testGetOrCreateUserRefusesToRelinkLinkedAccount(): void
    {
        $claims = $this->getSampleClaims();
        Functions\when('get_user_by')->justReturn(new WP_User(99, 'testuser', $claims['email']));
        Functions\when('get_user_meta')->alias(
            fn($user_id, $key, $single = false) => $key === 'oidc_subject' ? 'previous-owner' : ''
        );
        Functions\expect('update_user_meta')->never();

        $result = $this->handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_account_already_linked', $result->get_error_code());
    }

    /**
     * Test the same subject from another issuer does not open the account (#104).
     */
    public function testSubjectFromAnotherIssuerDoesNotResolve(): void
    {
        $meta = $this->fakeUserMeta([7 => ['oidc_subject' => '1001', 'oidc_issuer' => 'https://old.example.com']]);
        Functions\when('get_user_by')->justReturn(new WP_User(42, 'bob', 'bob@example.com'));
        $claims = ['sub' => '1001', 'iss' => 'https://new.example.com', 'email' => 'bob@example.com', 'email_verified' => true];

        // Links by email instead, and the next login finds that link although
        // both accounts share a subject.
        $this->assertSame(42, $this->handler->get_or_create_user($claims)->ID);
        $this->assertSame('https://new.example.com', $meta[42]['oidc_issuer']);
        Functions\when('get_user_by')->justReturn(false);
        $this->assertSame(42, $this->handler->get_or_create_user($claims)->ID);

        // The original owner still resolves at the old issuer.
        $claims['iss'] = 'https://old.example.com';
        $this->assertSame(7, $this->handler->get_or_create_user($claims)->ID);
    }

    /**
     * Test an account linked at another issuer is not relinked by email, even
     * when the subject is the same.
     */
    public function testAccountLinkedAtAnotherIssuerIsNotRelinked(): void
    {
        $this->fakeUserMeta([7 => ['oidc_subject' => '1001', 'oidc_issuer' => 'https://old.example.com']]);
        Functions\when('get_user_by')->justReturn(new WP_User(7, 'alice', 'alice@example.com'));

        $result = $this->handler->get_or_create_user(
            ['sub' => '1001', 'iss' => 'https://new.example.com', 'email' => 'alice@example.com', 'email_verified' => true]
        );

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_account_already_linked', $result->get_error_code());
    }

    /**
     * Test a link from an earlier version still works and gains its issuer.
     * UserInfo cannot choose which issuer that is.
     */
    public function testLinkWithoutIssuerIsBoundOnLogin(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => 'example.com',
        ]);
        $meta = $this->fakeUserMeta([7 => ['oidc_subject' => '1001']]);
        $claims = ['sub' => '1001', 'iss' => 'https://idp.example.com', 'email' => 'alice@example.com', 'email_verified' => true];

        $user = $this->handler->get_or_create_user($claims, ['sub' => '1001', 'iss' => 'https://evil.example.com']);

        $this->assertSame(7, $user->ID);
        $this->assertSame('https://idp.example.com', $meta[7]['oidc_issuer']);
    }

    /**
     * Test an issuer left behind without a subject does not block linking.
     */
    public function testLeftoverIssuerDoesNotBlockLinking(): void
    {
        $meta = $this->fakeUserMeta([7 => ['oidc_issuer' => 'https://old.example.com']]);
        Functions\when('get_user_by')->justReturn(new WP_User(7, 'alice', 'alice@example.com'));

        $user = $this->handler->get_or_create_user(
            ['sub' => '1001', 'iss' => 'https://new.example.com', 'email' => 'alice@example.com', 'email_verified' => true]
        );

        $this->assertSame(7, $user->ID);
        $this->assertSame('https://new.example.com', $meta[7]['oidc_issuer']);
    }

    /**
     * Back the user meta functions with an in-memory store.
     *
     * @param array<int, array<string, string>> $rows Meta values by user ID and key.
     * @return \ArrayObject<int, array<string, string>> The live store.
     */
    private function fakeUserMeta(array $rows): \ArrayObject
    {
        $meta = new \ArrayObject($rows);
        Functions\when('get_user_meta')->alias(fn($id, $key, $single = false) => $meta[$id][$key] ?? '');
        Functions\when('update_user_meta')->alias(function ($id, $key, $value) use ($meta) {
            $meta[$id] = [$key => $value] + ($meta[$id] ?? []);
            return true;
        });
        Functions\when('delete_user_meta')->alias(function ($id, $key) use ($meta) {
            $meta[$id] = array_diff_key($meta[$id] ?? [], [$key => 1]);
            return true;
        });
        Functions\when('get_users')->alias(function ($args) use ($meta) {
            $found = [];
            foreach ($meta as $id => $values) {
                $value = $values[$args['meta_key']] ?? null;
                if (null !== $value && $value === ($args['meta_value'] ?? $value)) {
                    $found[] = new WP_User($id, 'user' . $id, 'user' . $id . '@example.com');
                }
            }
            return array_slice($found, 0, $args['number'] ?? null);
        });

        return $meta;
    }

    /**
     * Test a lookalike email returned by the database is not linked (#103).
     */
    public function testGetOrCreateUserRefusesSimilarEmail(): void
    {
        $claims = $this->getSampleClaims();
        $claims['email'] = "\u{e4}dmin@example.com";
        Functions\when('is_email')->justReturn(true);
        Functions\when('get_user_by')->justReturn(new WP_User(1, 'admin', 'admin@example.com'));
        Functions\expect('update_user_meta')->never();

        $result = $this->handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_email_mismatch', $result->get_error_code());
    }

    /**
     * Test an email differing only in ASCII case still links.
     */
    public function testGetOrCreateUserLinksEmailRegardlessOfCase(): void
    {
        $claims = $this->getSampleClaims();
        $user = new WP_User(99, 'testuser', strtoupper($claims['email']));
        Functions\when('get_user_by')->justReturn($user);

        $this->assertSame($user, $this->handler->get_or_create_user($claims));
    }

    /**
     * Test create_user returns error when email is missing.
     */
    public function testCreateUserReturnsErrorWhenEmailMissing(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'email_claim' => 'email',
        ]);
        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);

        $claims = ['sub' => 'user123']; // No email

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Email is required', $result->get_error_message());
        $this->assertSame('missing_email', $result->get_error_data()['reason'] ?? null);
    }

    /**
     * Test create_user returns error when email is invalid.
     */
    public function testCreateUserReturnsErrorWhenEmailInvalid(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => false,
            'email_claim' => 'email',
        ]);
        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);
        Functions\when('is_email')->justReturn(false);

        $claims = [
            'sub' => 'user123',
            'email' => 'not-an-email',
        ];

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid email', $result->get_error_message());
        $this->assertSame('invalid_email', $result->get_error_data()['reason'] ?? null);
    }

    /**
     * Test create_user returns error when wp_insert_user fails.
     */
    public function testCreateUserReturnsErrorWhenInsertFails(): void
    {
        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);
        Functions\when('is_email')->justReturn(true);
        Functions\when('sanitize_user')->alias(fn($username) => $username);
        Functions\when('wp_insert_user')->justReturn(
            new WP_Error('insert_failed', 'Database error for private@example.com', ['reason' => 'creation_disabled'])
        );

        $claims = $this->getSampleClaims();
        $claims['email_verified'] = true;

        $result = $this->handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame(['reason' => 'user_insert_failed'], $result->get_error_data());
        $this->assertStringNotContainsString('private@example.com', $result->get_error_message());
    }

    /**
     * Test generate_display_name with only first name.
     */
    public function testGenerateDisplayNameWithOnlyFirstName(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_display_name');
        $reflection->setAccessible(true);

        $claims = ['given_name' => 'John'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('John', $result);
    }

    /**
     * Test generate_display_name with only last name.
     */
    public function testGenerateDisplayNameWithOnlyLastName(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_display_name');
        $reflection->setAccessible(true);

        $claims = ['family_name' => 'Doe'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('Doe', $result);
    }

    /**
     * Test generate_display_name falls back to username when no names.
     */
    public function testGenerateDisplayNameFallsBackToUsername(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_display_name');
        $reflection->setAccessible(true);

        $claims = ['preferred_username' => 'johndoe'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('johndoe', $result);
    }

    /**
     * Test get_default_role returns subscriber for invalid role.
     */
    public function testGetDefaultRoleReturnsSubscriberForInvalidRole(): void
    {
        Functions\when('get_option')->justReturn([
            'default_role' => 'invalid_role',
        ]);
        Functions\when('get_role')->alias(function($role) {
            return $role === 'subscriber' ? new \stdClass() : null;
        });

        $handler = new OIDC_User_Handler();
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'get_default_role');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($handler);

        $this->assertSame('subscriber', $result);
    }

    /**
     * Test get_default_role returns valid custom role.
     */
    public function testGetDefaultRoleReturnsValidCustomRole(): void
    {
        Functions\when('get_option')->justReturn([
            'default_role' => 'editor',
        ]);
        Functions\when('get_role')->alias(function($role) {
            return $role === 'editor' ? new \stdClass() : null;
        });

        $handler = new OIDC_User_Handler();
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'get_default_role');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($handler);

        $this->assertSame('editor', $result);
    }

    /**
     * Test is_email_verified returns false for unknown type.
     */
    public function testIsEmailVerifiedReturnsFalseForUnknownType(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => []]));
        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => new \stdClass()]));
    }

    /**
     * Test email verification defaults to required when not set.
     */
    public function testEmailVerificationDefaultsToRequiredWhenNotSet(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            // require_verified_email not set - should default to true
        ]);
        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->justReturn(false);

        $claims = $this->getSampleClaims();
        $claims['email_verified'] = false; // Not verified

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('email address not verified', $result->get_error_message());
    }

    /**
     * Test generate_username sanitizes special characters.
     */
    public function testGenerateUsernameSanitizesSpecialCharacters(): void
    {
        Functions\when('sanitize_user')->alias(function($username) {
            // Simulate WordPress sanitization removing special chars
            return preg_replace('/[^a-zA-Z0-9._@-]/', '', $username);
        });

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_username');
        $reflection->setAccessible(true);

        $claims = ['preferred_username' => 'john#doe!'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('johndoe', $result);
    }

    /**
     * Test generate_username uses random password when sanitization results in empty string.
     */
    public function testGenerateUsernameUsesRandomWhenSanitizationEmpty(): void
    {
        Functions\when('sanitize_user')->justReturn('');
        Functions\when('wp_generate_password')->justReturn('abc123');

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'generate_username');
        $reflection->setAccessible(true);

        $claims = ['preferred_username' => '###'];

        $result = $reflection->invoke($this->handler, $claims);

        $this->assertSame('oidc_user_abc123', $result);
    }

    /**
     * Test get_claim_value with custom claim mapping.
     */
    public function testGetClaimValueWithCustomMapping(): void
    {
        Functions\when('get_option')->justReturn([
            'email_claim' => 'custom_email_field',
        ]);

        $handler = new OIDC_User_Handler();
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'get_claim_value');
        $reflection->setAccessible(true);

        $claims = [
            'email' => 'standard@example.com',
            'custom_email_field' => 'custom@example.com',
        ];

        $result = $reflection->invoke($handler, $claims, 'email_claim', 'email');

        $this->assertSame('custom@example.com', $result);
    }

    /**
     * Test ensure_unique_username with multiple collisions.
     */
    public function testEnsureUniqueUsernameWithMultipleCollisions(): void
    {
        $callCount = 0;
        Functions\when('username_exists')->alias(function ($username) use (&$callCount) {
            $callCount++;
            // First 3 checks return true (username exists), fourth returns false
            return $callCount <= 3;
        });

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'ensure_unique_username');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->handler, 'johndoe');

        $this->assertSame('johndoe_3', $result);
    }

    /**
     * Test is_email_domain_allowed handles whitespace around domains.
     */
    public function testIsEmailDomainAllowedHandlesWhitespace(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => '  example.com  ,  test.org  ',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
        $this->assertTrue($reflection->invoke($handler, 'user@test.org'));
    }

    /**
     * Test is_email_domain_allowed handles empty entries in domain list.
     */
    public function testIsEmailDomainAllowedIgnoresEmptyEntries(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'example.com,,,,test.org,',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
        $this->assertTrue($reflection->invoke($handler, 'user@test.org'));
        $this->assertFalse($reflection->invoke($handler, 'user@other.com'));
    }

    /**
     * Test is_email_domain_allowed prevents partial domain matching.
     */
    public function testIsEmailDomainAllowedPreventsPartialMatch(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'example.com',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        // Should NOT match: "badexample.com" is not "example.com"
        $this->assertFalse($reflection->invoke($handler, 'user@badexample.com'));
        $this->assertFalse($reflection->invoke($handler, 'user@example.com.evil.com'));
        // Should match
        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
    }

    /**
     * Test is_email_domain_allowed with wildcard doesn't match unrelated domains.
     */
    public function testIsEmailDomainAllowedWildcardDoesNotMatchUnrelated(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => '*.example.com',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        // Wildcard *.example.com should NOT match:
        $this->assertFalse($reflection->invoke($handler, 'user@notexample.com'));
        $this->assertFalse($reflection->invoke($handler, 'user@example.com.evil.com'));
        // Should match:
        $this->assertTrue($reflection->invoke($handler, 'user@example.com'));
        $this->assertTrue($reflection->invoke($handler, 'user@sub.example.com'));
    }

    /**
     * Test is_email_domain_allowed with multiple domains including wildcards.
     */
    public function testIsEmailDomainAllowedMixedDomainsAndWildcards(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'exact.com, *.wildcard.org',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@exact.com'));
        $this->assertTrue($reflection->invoke($handler, 'user@wildcard.org'));
        $this->assertTrue($reflection->invoke($handler, 'user@sub.wildcard.org'));
        $this->assertFalse($reflection->invoke($handler, 'user@sub.exact.com'));
        $this->assertFalse($reflection->invoke($handler, 'user@other.com'));
    }

    /**
     * Test is_email_domain_allowed with only whitespace returns true (no restrictions).
     */
    public function testIsEmailDomainAllowedWithOnlyWhitespaceAllowsAll(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => '   ',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($handler, 'user@anydomain.com'));
    }

    /**
     * Test is_email_domain_allowed handles email with multiple @ signs.
     */
    public function testIsEmailDomainAllowedRejectsMultipleAtSigns(): void
    {
        Functions\when('get_option')->justReturn([
            'allowed_email_domains' => 'example.com',
        ]);

        $handler = new OIDC_User_Handler();

        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_domain_allowed');
        $reflection->setAccessible(true);

        // Multiple @ signs should result in invalid parsing
        $this->assertFalse($reflection->invoke($handler, 'user@domain@example.com'));
    }

    /**
     * Test is_email_verified handles string with whitespace.
     */
    public function testIsEmailVerifiedHandlesWhitespaceInString(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => ' true ']));
        $this->assertTrue($reflection->invoke($this->handler, ['email_verified' => ' 1 ']));
        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => ' false ']));
    }

    /**
     * Test is_email_verified returns false for null value.
     */
    public function testIsEmailVerifiedReturnsFalseForNull(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => null]));
    }

    /**
     * Test is_email_verified returns false for float values.
     */
    public function testIsEmailVerifiedReturnsFalseForFloat(): void
    {
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'is_email_verified');
        $reflection->setAccessible(true);

        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => 1.0]));
        $this->assertFalse($reflection->invoke($this->handler, ['email_verified' => 0.0]));
    }

    /**
     * Test metadata storage failure when linking existing user.
     */
    public function testMetadataStorageFailureWhenLinkingExistingUser(): void
    {
        $claims = $this->getSampleClaims();
        $claims['email_verified'] = true;

        // Mock: no user found by subject
        Functions\when('get_users')->justReturn([]);

        // Mock: existing user found by email
        $existingUser = new WP_User(99, 'testuser', $claims['email']);

        Functions\when('get_user_by')->alias(function ($field, $value) use ($existingUser, $claims) {
            if ($field === 'email' && $value === $claims['email']) {
                return $existingUser;
            }
            return false;
        });

        // Mock: update_user_meta fails
        Functions\when('update_user_meta')->justReturn(false);

        $result = $this->handler->get_or_create_user($claims);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_metadata_storage_failed', $result->get_error_code());
    }

    /**
     * Non-string mapped email claims must fail closed before merge or lookup.
     *
     * @dataProvider malformedTextClaimProvider
     */
    public function testMalformedTextClaimsAreRejected(
        array $idTokenOverrides,
        array $userinfoOverrides,
        array $settingsOverrides = []
    ): void {
        if ([] !== $settingsOverrides) {
            Functions\when('get_option')->justReturn(array_merge([
                'create_users' => true,
                'require_verified_email' => true,
                'default_role' => 'subscriber',
                'username_claim' => 'preferred_username',
                'email_claim' => 'email',
                'first_name_claim' => 'given_name',
                'last_name_claim' => 'family_name',
                'allowed_email_domains' => '',
            ], $settingsOverrides));
            $handler = new OIDC_User_Handler();
        } else {
            $handler = $this->handler;
        }

        Functions\expect('wp_insert_user')->never();
        Functions\expect('wp_update_user')->never();

        $idToken = array_merge($this->getSampleClaims(), $idTokenOverrides);
        $userinfo = array_merge(['sub' => $idToken['sub']], $userinfoOverrides);

        $result = $handler->get_or_create_user($idToken, $userinfo);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_invalid_claim', $result->get_error_code());
        $this->assertStringNotContainsString('private-payload', $result->get_error_message());
    }

    /**
     * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2?: array<string, string>}>
     */
    public static function malformedTextClaimProvider(): array
    {
        $object = new \stdClass();
        $object->private = 'private-payload';

        return [
            'email object in ID token' => [['email' => $object], []],
            'email array in UserInfo' => [[], ['email' => ['private-payload']]],
            'email integer in ID token' => [['email' => 12345], []],
            'email null in ID token' => [['email' => null], []],
            'email null in UserInfo' => [[], ['email' => null]],
            'mapped email claim array' => [
                ['custom_mail' => ['private-payload']],
                [],
                ['email_claim' => 'custom_mail'],
            ],
            'mapped email claim array in UserInfo' => [
                ['custom_mail' => 'mapped@example.com'],
                ['custom_mail' => ['private-payload']],
                ['email_claim' => 'custom_mail'],
            ],
        ];
    }

    public function testLinkedUserIgnoresMalformedOptionalProfileClaims(): void
    {
        $claims = $this->getSampleClaims();
        $this->fakeUserMeta([
            42 => [
                'oidc_subject' => $claims['sub'],
                'oidc_issuer' => $claims['iss'],
            ],
        ]);
        $existingUser = new WP_User(42, 'linkeduser', $claims['email']);
        Functions\when('get_user_by')->alias(
            fn($field, $value) => 'ID' === $field && 42 === $value ? $existingUser : false
        );
        Functions\expect('wp_update_user')->never();
        Functions\expect('wp_insert_user')->never();

        $result = $this->handler->get_or_create_user(array_merge($claims, [
            'name' => ['private-payload'],
            'preferred_username' => ['private-payload'],
            'given_name' => ['private-payload'],
            'family_name' => 987,
        ]));

        $this->assertInstanceOf(WP_User::class, $result);
        $this->assertSame(42, $result->ID);
    }

    public function testNewUserIgnoresMalformedOptionalProfileClaims(): void
    {
        Functions\when('is_email')->justReturn(true);
        $inserted = null;
        Functions\when('wp_insert_user')->alias(static function ($userdata) use (&$inserted) {
            $inserted = $userdata;
            return 55;
        });
        Functions\when('get_user_by')->alias(
            static function ($field, $value) use (&$inserted) {
                return 'ID' === $field && 55 === $value ? new WP_User(55, $inserted['user_login'], $inserted['user_email']) : false;
            }
        );

        $claims = $this->getSampleClaims();
        $result = $this->handler->get_or_create_user(array_merge($claims, [
            'name' => ['private-payload'],
            'preferred_username' => ['private-payload'],
            'given_name' => ['private-payload'],
            'family_name' => new \stdClass(),
        ]));

        $this->assertInstanceOf(WP_User::class, $result);
        $this->assertSame(55, $result->ID);
        $this->assertIsArray($inserted);
        $this->assertSame($claims['email'], $inserted['user_email']);
        $this->assertStringStartsNotWith('private-payload', $inserted['user_login']);
    }

    public function testMappedMailClaimAllowsUnmappedMalformedEmailAndRejectsMalformedMail(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'email_claim' => 'mail',
            'allowed_email_domains' => '',
        ]);
        Functions\when('is_email')->justReturn(true);
        Functions\when('get_user_by')->alias(
            fn($field, $value) => 'ID' === $field ? new WP_User(66, 'mailuser', 'mapped@example.com') : false
        );

        $handler = new OIDC_User_Handler();
        $claims = [
            'sub' => 'mail-sub-1',
            'iss' => 'https://idp.example.com',
            'mail' => 'mapped@example.com',
            'email' => ['unmapped-non-string'],
            'email_verified' => true,
        ];

        $result = $handler->get_or_create_user($claims);
        $this->assertInstanceOf(WP_User::class, $result);

        Functions\expect('wp_insert_user')->never();
        $badResult = $handler->get_or_create_user(array_merge($claims, ['mail' => ['private-payload']]));
        $this->assertInstanceOf(WP_Error::class, $badResult);
        $this->assertSame('oidc_invalid_claim', $badResult->get_error_code());
    }

    public function testSubOnlyAndUnrelatedStructuredClaimsArePreserved(): void
    {
        $existingUser = new WP_User(42, 'linkeduser', 'user@example.com');
        $this->fakeUserMeta([
            42 => [
                'oidc_subject' => 'user-123-abc',
                'oidc_issuer' => 'https://idp.example.com',
            ],
        ]);
        Functions\when('get_user_by')->alias(
            fn($field, $value) => 'ID' === $field && 42 === $value ? $existingUser : false
        );

        // Matching sub-only claims with no optional text values still authenticate.
        $result = $this->handler->get_or_create_user(
            ['sub' => 'user-123-abc', 'iss' => 'https://idp.example.com'],
            ['sub' => 'user-123-abc']
        );
        $this->assertInstanceOf(WP_User::class, $result);

        // Null optional text claims and unrelated structured claims are accepted.
        $claims = [
            'sub' => 'user-123-abc',
            'iss' => 'https://idp.example.com',
            'given_name' => null,
            'family_name' => null,
            'preferred_username' => null,
            'address' => ['street_address' => '123 Example St'],
            'custom_struct' => ['nested' => [1, 2]],
        ];
        $result = $this->handler->get_or_create_user($claims);
        $this->assertInstanceOf(WP_User::class, $result);
    }

    public function testNormalProfileWithMappedTextClaimsStillSucceeds(): void
    {
        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'default_role' => 'subscriber',
            'username_claim' => 'login_name',
            'email_claim' => 'mail_address',
            'first_name_claim' => 'first_label',
            'last_name_claim' => 'last_label',
            'allowed_email_domains' => '',
        ]);
        Functions\when('get_user_by')->alias(
            fn($field, $value) => 'ID' === $field ? new WP_User(1, 'mappeduser', 'mapped@example.com') : false
        );

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user([
            'sub' => 'mapped-sub-1',
            'iss' => 'https://idp.example.com',
            'mail_address' => 'mapped@example.com',
            'email_verified' => true,
            'login_name' => 'mappeduser',
            'first_label' => 'Mapped',
            'last_label' => 'Person',
            'name' => 'Mapped Person',
        ]);

        $this->assertInstanceOf(WP_User::class, $result);
    }

    public function testHandlerLogsExcludeSensitiveDataAndWpErrorMessages(): void
    {
        $run = static function (callable $callback): string {
            $logFile = tempnam(sys_get_temp_dir(), 'oidc-user-log-');
            $previousLog = ini_set('error_log', $logFile);
            try {
                $callback();
                return (string) file_get_contents($logFile);
            } finally {
                ini_set('error_log', $previousLog);
                unlink($logFile);
            }
        };

        $secretSub = 'secret-subject-98765';
        $otherSub = 'other-secret-subject-12345';

        $mismatchResult = null;
        $mismatchLog = $run(function () use (&$mismatchResult, $secretSub, $otherSub) {
            $mismatchResult = $this->handler->get_or_create_user(
                ['sub' => $secretSub, 'email' => 'private.person@example.com'],
                ['sub' => $otherSub]
            );
        });
        $this->assertInstanceOf(WP_Error::class, $mismatchResult);
        $this->assertSame('oidc_sub_mismatch', $mismatchResult->get_error_code());
        $this->assertSame('', $mismatchLog);
        $this->assertStringNotContainsString($secretSub, $mismatchLog);
        $this->assertStringNotContainsString($otherSub, $mismatchLog);
        $this->assertStringNotContainsString('private.person@example.com', $mismatchLog);

        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => 'allowed.example',
        ]);
        $domainResult = null;
        $domainLog = $run(function () use (&$domainResult, $secretSub) {
            $domainResult = (new OIDC_User_Handler())->get_or_create_user([
                'sub' => $secretSub,
                'email' => 'private.person@blocked.example',
                'email_verified' => true,
            ]);
        });
        $this->assertInstanceOf(WP_Error::class, $domainResult);
        $this->assertSame('oidc_domain_not_allowed', $domainResult->get_error_code());
        $this->assertSame('', $domainLog);
        $this->assertStringNotContainsString('private.person@blocked.example', $domainLog);
        $this->assertStringNotContainsString($secretSub, $domainLog);

        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
            'allowed_email_domains' => '',
            'first_name_claim' => 'given_name',
            'last_name_claim' => 'family_name',
            'username_claim' => 'preferred_username',
            'email_claim' => 'email',
        ]);
        $claims = [
            'sub' => $secretSub,
            'iss' => 'https://idp.example.com',
            'email' => 'private.person@example.com',
            'email_verified' => true,
            'given_name' => 'Private',
        ];
        $existingUser = new WP_User(99, 'privateuser', 'private.person@example.com');
        Functions\when('get_users')->justReturn([]);
        Functions\when('get_user_by')->alias(
            fn($field, $value) => 'email' === $field ? $existingUser : false
        );
        Functions\when('update_user_meta')->justReturn(false);

        $linkResult = null;
        $linkLog = $run(function () use (&$linkResult, $claims) {
            $linkResult = (new OIDC_User_Handler())->get_or_create_user($claims);
        });
        $this->assertInstanceOf(WP_Error::class, $linkResult);
        $this->assertSame('oidc_metadata_storage_failed', $linkResult->get_error_code());
        $this->assertSame('', $linkLog);
        $this->assertStringNotContainsString('private.person@example.com', $linkLog);
        $this->assertStringNotContainsString($secretSub, $linkLog);

        // Linked user whose profile update fails with a WP_Error containing personal data.
        $this->fakeUserMeta([42 => ['oidc_subject' => $secretSub, 'oidc_issuer' => 'https://idp.example.com']]);
        $linkedUser = new WP_User(42, 'linkedprivate', 'private.person@example.com');
        Functions\when('get_user_by')->alias(
            fn($field, $value) => 'ID' === $field ? $linkedUser : false
        );
        Functions\when('wp_update_user')->justReturn(
            new WP_Error('private.person@example.com', 'SQL failure for private.person@example.com and ' . $secretSub)
        );

        $updateResult = null;
        $updateLog = $run(function () use (&$updateResult, $claims) {
            $updateResult = (new OIDC_User_Handler())->get_or_create_user($claims);
        });
        $this->assertInstanceOf(WP_User::class, $updateResult);
        $this->assertSame(42, $updateResult->ID);
        $this->assertStringContainsString('profile_update_failed', $updateLog);
        $this->assertStringNotContainsString('user_id', $updateLog);
        $this->assertStringNotContainsString('private.person@example.com', $updateLog);
        $this->assertStringNotContainsString($secretSub, $updateLog);
        $this->assertStringNotContainsString('SQL failure', $updateLog);
    }

    public function testUserRetrievalFailureLogExcludesPersonalData(): void
    {
        $this->fakeUserMeta([]);
        Functions\when('get_user_by')->justReturn(false);
        Functions\when('wp_insert_user')->justReturn(77);
        Functions\when('update_user_meta')->justReturn(true);

        $secretSub = 'secret-subject-98765';
        $email = 'private.person@example.com';

        $logFile = tempnam(sys_get_temp_dir(), 'oidc-user-log-');
        $previousLog = ini_set('error_log', $logFile);
        try {
            $result = $this->handler->get_or_create_user([
                'sub' => $secretSub,
                'iss' => 'https://idp.example.com',
                'email' => $email,
                'email_verified' => true,
            ]);
            $log = (string) file_get_contents($logFile);
        } finally {
            ini_set('error_log', $previousLog);
            unlink($logFile);
        }

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_user_retrieval_failed', $result->get_error_code());
        $this->assertSame('', $log);
        $this->assertStringNotContainsString($secretSub, $log);
        $this->assertStringNotContainsString($email, $log);
    }
}
