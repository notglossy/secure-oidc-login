<?php
/**
 * Tests for environment overrides in OIDC_User_Handler.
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
 * Tests for user creation and claim mapping environment overrides.
 *
 * @covers OIDC_User_Handler
 */
class OIDCUserOverridesTest extends OIDCTestCase
{
    private const ENV_KEYS = [
        'SECURE_OIDC_CREATE_USERS',
        'SECURE_OIDC_REQUIRE_VERIFIED_EMAIL',
        'SECURE_OIDC_USERNAME_CLAIM',
        'SECURE_OIDC_EMAIL_CLAIM',
        'SECURE_OIDC_FIRST_NAME_CLAIM',
        'SECURE_OIDC_LAST_NAME_CLAIM',
    ];

    protected function setUp(): void
    {
        parent::setUp();

        Functions\stubs([
            'get_users' => static fn($args) => [],
            'get_user_meta' => static fn($user_id, $key, $single = false) => $single ? '' : [],
            'update_user_meta' => static fn($user_id, $key, $value) => true,
            'wp_insert_user' => static fn($userdata) => 123,
            'wp_generate_password' => static fn($length, $special = false, $extra_special = false) => 'random-password-123',
            'get_role' => static fn($role) => new \stdClass(),
            'username_exists' => static fn($username) => false,
            'do_action' => null,
        ]);
    }

    protected function tearDown(): void
    {
        foreach (self::ENV_KEYS as $key) {
            putenv($key);
        }

        parent::tearDown();
    }

    /**
     * @dataProvider createUsersOverrideProvider
     */
    public function testCreateUsersEnvironmentOverride(
        ?string $environment,
        array $options,
        bool $expectedCreation
    ): void {
        if (null === $environment) {
            putenv('SECURE_OIDC_CREATE_USERS');
        } else {
            putenv('SECURE_OIDC_CREATE_USERS=' . $environment);
        }

        Functions\when('get_option')->justReturn($options);
        Functions\when('get_user_by')->alias(
            static fn($field, $value) => 'ID' === $field
                ? new WP_User(123, 'oidc-user', 'user@example.com')
                : false
        );

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user([
            'sub' => 'subject-123',
            'iss' => 'https://idp.example.com',
            'preferred_username' => 'oidc-user',
            'email' => 'user@example.com',
            'email_verified' => true,
        ]);

        if ($expectedCreation) {
            $this->assertInstanceOf(WP_User::class, $result);
            $this->assertSame(123, $result->ID);
        } else {
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_error', $result->get_error_code());
            $this->assertStringContainsString('creation is disabled', $result->get_error_message());
            $this->assertSame('creation_disabled', $result->get_error_data()['reason'] ?? null);
        }
    }

    /**
     * @return array<string, array{0: ?string, 1: array<string, mixed>, 2: bool}>
     */
    public static function createUsersOverrideProvider(): array
    {
        return [
            'true environment overrides false option' => ['true', ['create_users' => false], true],
            'false environment overrides true option' => ['false', ['create_users' => true], false],
            'unset environment uses true option' => [null, ['create_users' => true], true],
            'unset environment defaults to false' => [null, [], false],
            'invalid environment uses true option' => ['invalid', ['create_users' => true], true],
            'invalid environment defaults to false' => ['invalid', [], false],
        ];
    }

    public function testClaimMappingsUseEnvironmentValues(): void
    {
        putenv('SECURE_OIDC_USERNAME_CLAIM=env_username');
        putenv('SECURE_OIDC_EMAIL_CLAIM=env_email');
        putenv('SECURE_OIDC_FIRST_NAME_CLAIM=env_first_name');
        putenv('SECURE_OIDC_LAST_NAME_CLAIM=env_last_name');

        Functions\when('get_option')->justReturn([
            'username_claim' => 'stored_username',
            'email_claim' => 'stored_email',
            'first_name_claim' => 'stored_first_name',
            'last_name_claim' => 'stored_last_name',
        ]);

        $handler = new OIDC_User_Handler();
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'get_claim_value');
        $reflection->setAccessible(true);
        $claims = [
            'stored_username' => 'stored-user',
            'stored_email' => 'stored@example.com',
            'stored_first_name' => 'Stored',
            'stored_last_name' => 'Name',
            'env_username' => 'environment-user',
            'env_email' => 'environment@example.com',
            'env_first_name' => 'Environment',
            'env_last_name' => 'Name',
        ];

        $this->assertSame('environment-user', $reflection->invoke($handler, $claims, 'username_claim', 'preferred_username'));
        $this->assertSame('environment@example.com', $reflection->invoke($handler, $claims, 'email_claim', 'email'));
        $this->assertSame('Environment', $reflection->invoke($handler, $claims, 'first_name_claim', 'given_name'));
        $this->assertSame('Name', $reflection->invoke($handler, $claims, 'last_name_claim', 'family_name'));
    }

    public function testClaimMappingsUseStoredValuesWhenEnvironmentIsUnset(): void
    {
        Functions\when('get_option')->justReturn([
            'username_claim' => 'stored_username',
            'email_claim' => 'stored_email',
            'first_name_claim' => 'stored_first_name',
            'last_name_claim' => 'stored_last_name',
        ]);

        $handler = new OIDC_User_Handler();
        $reflection = new \ReflectionMethod(OIDC_User_Handler::class, 'get_claim_value');
        $reflection->setAccessible(true);
        $claims = [
            'stored_username' => 'stored-user',
            'stored_email' => 'stored@example.com',
            'stored_first_name' => 'Stored',
            'stored_last_name' => 'Name',
        ];

        $this->assertSame('stored-user', $reflection->invoke($handler, $claims, 'username_claim', 'preferred_username'));
        $this->assertSame('stored@example.com', $reflection->invoke($handler, $claims, 'email_claim', 'email'));
        $this->assertSame('Stored', $reflection->invoke($handler, $claims, 'first_name_claim', 'given_name'));
        $this->assertSame('Name', $reflection->invoke($handler, $claims, 'last_name_claim', 'family_name'));
    }

    public function testEmailVerificationIsRequiredByDefault(): void
    {
        Functions\when('get_option')->justReturn(['create_users' => true]);
        Functions\when('get_user_by')->justReturn(
            new WP_User(99, 'existing-user', 'user@example.com')
        );

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user([
            'sub' => 'subject-123',
            'iss' => 'https://idp.example.com',
            'email' => 'user@example.com',
            'email_verified' => false,
        ]);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('email address not verified', $result->get_error_message());
        $this->assertSame('email_unverified', $result->get_error_data()['reason'] ?? null);
    }

    public function testMalformedEnvironmentMappedEmailIsRejected(): void
    {
        putenv('SECURE_OIDC_EMAIL_CLAIM=env_email');
        putenv('SECURE_OIDC_FIRST_NAME_CLAIM=env_first_name');

        Functions\when('get_option')->justReturn(['create_users' => true]);
        Functions\expect('wp_insert_user')->never();

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user([
            'sub' => 'subject-123',
            'iss' => 'https://idp.example.com',
            'env_email' => ['not-a-string'],
            'env_first_name' => 'ValidName',
        ]);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_invalid_claim', $result->get_error_code());
    }

    public function testMalformedEnvironmentMappedFirstNameIsIgnored(): void
    {
        putenv('SECURE_OIDC_EMAIL_CLAIM=env_email');
        putenv('SECURE_OIDC_FIRST_NAME_CLAIM=env_first_name');

        Functions\when('get_option')->justReturn(['create_users' => true]);
        Functions\when('is_email')->justReturn(true);
        Functions\when('get_user_by')->alias(
            static fn($field, $value) => 'ID' === $field
                ? new WP_User(123, 'oidc-user', 'valid@example.com')
                : false
        );

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user([
            'sub' => 'subject-123',
            'iss' => 'https://idp.example.com',
            'env_email' => 'valid@example.com',
            'email_verified' => true,
            'env_first_name' => ['not-a-string'],
        ], [
            'sub' => 'subject-123',
            'env_first_name' => ['not-a-string'],
        ]);

        $this->assertInstanceOf(WP_User::class, $result);
        $this->assertSame(123, $result->ID);
    }

    public function testFalseEnvironmentDisablesEmailVerificationRequirement(): void
    {
        putenv('SECURE_OIDC_REQUIRE_VERIFIED_EMAIL=false');

        Functions\when('get_option')->justReturn([
            'create_users' => true,
            'require_verified_email' => true,
        ]);
        Functions\when('get_user_by')->justReturn(
            new WP_User(99, 'existing-user', 'user@example.com')
        );

        $handler = new OIDC_User_Handler();
        $result = $handler->get_or_create_user([
            'sub' => 'subject-123',
            'iss' => 'https://idp.example.com',
            'email' => 'user@example.com',
            'email_verified' => false,
        ]);

        $this->assertInstanceOf(WP_User::class, $result);
        $this->assertSame(99, $result->ID);
    }
}
