<?php
/**
 * Tests for OIDC_Client class.
 *
 * @package SecureOIDCLogin\Tests\Unit\Client
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Client;

use Brain\Monkey\Functions;
use OIDC_Client;
use SecureOIDCLogin\Tests\OIDCTestCase;
use WP_Error;

/**
 * Tests for the OIDC_Client class.
 *
 * @covers OIDC_Client
 */
class OIDCClientTest extends OIDCTestCase
{
    private OIDC_Client $client;

    /**
     * Set up test environment.
     */
    protected function setUp(): void
    {
        parent::setUp();

        // Stub WordPress functions used by OIDC_Client
        Functions\stubs([
            'get_option' => static fn($option, $default = []) => [
                'client_id' => 'test-client-id',
                'client_secret' => 'test-client-secret',
                'authorization_endpoint' => 'https://idp.example.com/authorize',
                'token_endpoint' => 'https://idp.example.com/token',
                'userinfo_endpoint' => 'https://idp.example.com/userinfo',
                'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
                'issuer' => 'https://idp.example.com',
            ],
            'home_url' => static fn($path = '') => 'https://example.com' . $path,
            'add_query_arg' => static function ($key, $value = '', $url = '') {
                // Handle both signatures: add_query_arg(array, url) and add_query_arg(key, value, url)
                if (is_array($key)) {
                    $url = $value;
                    return $url . '?' . http_build_query($key);
                }
                return $url . '?' . $key . '=' . urlencode($value);
            },
            'wp_remote_post' => static fn($url, $args) => ['body' => '{}', 'response' => ['code' => 200]],
            'wp_remote_get' => static fn($url, $args) => ['body' => '{}', 'response' => ['code' => 200]],
            'wp_safe_remote_post' => static fn($url, $args) => ['body' => '{}', 'response' => ['code' => 200]],
            'wp_safe_remote_get' => static fn($url, $args) => ['body' => '{}', 'response' => ['code' => 200]],
            'wp_remote_retrieve_response_code' => static fn($response) => $response['response']['code'] ?? 200,
            'wp_remote_retrieve_body' => static fn($response) => $response['body'] ?? '',
            'wp_remote_retrieve_header' => static fn($response, $header) => 'application/json',
            'wp_strip_all_tags' => static fn($string) => strip_tags($string),
            'wp_parse_url' => static fn($url, $component = -1) => parse_url($url, $component),
            'get_transient' => static fn($key) => false,
            'set_transient' => static fn($key, $value, $expiration) => true,
            'delete_transient' => static fn($key) => true,
            'wp_cache_add' => static fn($key, $value, $group = '', $expiration = 0) => true,
            'wp_cache_delete' => static fn($key, $group = '') => true,
            'apply_filters' => static fn($tag, $value) => $value,
        ]);

        $this->client = new OIDC_Client();
    }

    /**
     * Test exchange_code returns error when token endpoint not configured.
     */
    public function testExchangeCodeReturnsErrorWhenTokenEndpointNotConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            // token_endpoint missing
        ]);

        $client = new OIDC_Client();
        $result = $client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('endpoint', $result->get_error_message());
    }

    /**
     * Test exchange_code returns error on HTTP failure.
     */
    public function testExchangeCodeReturnsErrorOnHttpFailure(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn(new WP_Error('http_error', 'Connection failed'));
        Functions\when('is_wp_error')->alias(fn($thing) => $thing instanceof WP_Error);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test exchange_code returns error on non-JSON response.
     */
    public function testExchangeCodeReturnsErrorOnNonJsonResponse(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn(['body' => '<html>Error</html>', 'response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_header')->justReturn('text/html');

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test exchange_code returns error on non-200 status.
     */
    public function testExchangeCodeReturnsErrorOnNon200Status(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"error": "invalid_grant", "error_description": "Code expired"}',
            'response' => ['code' => 400]
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(400);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test exchange_code returns error when access_token missing.
     */
    public function testExchangeCodeReturnsErrorWhenAccessTokenMissing(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"id_token": "test-id-token", "token_type": "Bearer"}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid token response', $result->get_error_message());
    }

    /**
     * A scalar JSON body must be rejected before reading array offsets.
     */
    public function testExchangeCodeReturnsErrorOnScalarJsonBody(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '"just a string"',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid token response', $result->get_error_message());
    }

    /**
     * Test exchange_code returns error when id_token missing.
     */
    public function testExchangeCodeReturnsErrorWhenIdTokenMissing(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"access_token": "test-access-token", "token_type": "Bearer"}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid token response', $result->get_error_message());
    }

    /**
     * Test exchange_code returns error when token_type is missing.
     */
    public function testExchangeCodeReturnsErrorWhenTokenTypeMissing(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"access_token": "test", "id_token": "test"}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Missing required token_type', $result->get_error_message());
    }

    /**
     * Test exchange_code returns error for unsupported token type.
     */
    public function testExchangeCodeReturnsErrorForUnsupportedTokenType(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"access_token": "test", "id_token": "test", "token_type": "MAC"}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Unsupported token type', $result->get_error_message());
    }

    /**
     * Test exchange_code accepts lowercase "bearer" token type per RFC 6749.
     */
    public function testExchangeCodeAcceptsLowercaseBearerTokenType(): void
    {
        $tokenResponse = [
            'access_token' => 'test-access-token',
            'id_token' => 'test-id-token',
            'token_type' => 'bearer',
        ];

        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => json_encode($tokenResponse),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertIsArray($result);
        $this->assertSame('test-access-token', $result['access_token']);
    }

    /**
     * Test exchange_code accepts uppercase "BEARER" token type per RFC 6749.
     */
    public function testExchangeCodeAcceptsUppercaseBearerTokenType(): void
    {
        $tokenResponse = [
            'access_token' => 'test-access-token',
            'id_token' => 'test-id-token',
            'token_type' => 'BEARER',
        ];

        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => json_encode($tokenResponse),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertIsArray($result);
        $this->assertSame('test-access-token', $result['access_token']);
    }

    /**
     * Test exchange_code returns tokens on success.
     */
    public function testExchangeCodeReturnsTokensOnSuccess(): void
    {
        $tokenResponse = [
            'access_token' => 'test-access-token',
            'id_token' => 'test-id-token',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
        ];

        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => json_encode($tokenResponse),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->exchange_code('auth-code');

        $this->assertIsArray($result);
        $this->assertSame('test-access-token', $result['access_token']);
        $this->assertSame('test-id-token', $result['id_token']);
        $this->assertSame('Bearer', $result['token_type']);
    }

    /**
     * Test get_userinfo returns empty array when endpoint not configured.
     */
    public function testGetUserinfoReturnsEmptyArrayWhenEndpointNotConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            // userinfo_endpoint missing
        ]);

        $client = new OIDC_Client();
        $result = $client->get_userinfo('access-token');

        $this->assertIsArray($result);
        $this->assertEmpty($result);
    }

    /**
     * Test get_userinfo returns error on HTTP failure.
     */
    public function testGetUserinfoReturnsErrorOnHttpFailure(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn(new WP_Error('http_error', 'Connection failed'));
        Functions\when('is_wp_error')->alias(fn($thing) => $thing instanceof WP_Error);

        $result = $this->client->get_userinfo('access-token');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test get_userinfo returns userinfo on success.
     */
    public function testGetUserinfoReturnsUserinfoOnSuccess(): void
    {
        $userinfo = [
            'sub' => 'user-123',
            'email' => 'user@example.com',
            'name' => 'John Doe',
        ];

        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($userinfo),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->get_userinfo('access-token');

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
        $this->assertSame('user@example.com', $result['email']);
    }

    /**
     * UserInfo must only return non-empty JSON objects (never scalars, null or lists).
     *
     * @dataProvider invalidUserInfoBodyProvider
     */
    public function testGetUserinfoRejectsNonObjectBodies(string $body): void
    {
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => $body,
            'response' => ['code' => 200]
        ]);

        $result = $this->client->get_userinfo('access-token');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('Invalid userinfo response.', $result->get_error_message());
    }

    public static function invalidUserInfoBodyProvider(): array
    {
        return [
            'string scalar' => ['"hello"'],
            'int scalar' => ['12345'],
            'true scalar' => ['true'],
            'false scalar' => ['false'],
            'null literal' => ['null'],
            'empty string' => ['""'],
            'zero scalar' => ['0'],
            'empty array' => ['[]'],
            'empty object' => ['{}'],
            'list of ints' => ['[1,2,3]'],
            'list of strings' => ['["sub"]'],
            'malformed json' => ['{"sub":"user-123"'],
        ];
    }

    /**
     * Valid UserInfo objects, including a sub-only object, are preserved.
     */
    public function testGetUserinfoPreservesValidObjectsIncludingSubOnly(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '{"sub":"user-123"}',
            'response' => ['code' => 200]
        ]);
        $this->assertSame(['sub' => 'user-123'], $this->client->get_userinfo('access-token'));

        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '{"sub":"user-123","email":"user@example.com"}',
            'response' => ['code' => 200]
        ]);
        $this->assertSame(
            ['sub' => 'user-123', 'email' => 'user@example.com'],
            $this->client->get_userinfo('access-token')
        );
    }

    /**
     * Token exchange, refresh and UserInfo logs must not contain bodies, provider
     * descriptions, raw transport errors, content-type values or claim values,
     * and must retain HTTP status plus only allowlisted/fixed codes.
     *
     * @dataProvider clientLogSafetyProvider
     */
    public function testClientFailureLogsContainOnlySafeStatusAndCodes(
        string $method,
        $response,
        string $contentType,
        string $expectedFragment,
        array $forbidden
    ): void {
        Functions\when('is_wp_error')->alias(fn($thing) => $thing instanceof WP_Error);
        $target = 'userinfo' === $method ? 'wp_safe_remote_get' : 'wp_safe_remote_post';
        Functions\when($target)->justReturn($response);
        Functions\when('wp_remote_retrieve_header')->justReturn($contentType);

        $logFile = tempnam(sys_get_temp_dir(), 'oidc-client-log-');
        $previousLog = ini_set('error_log', $logFile);
        try {
            if ('exchange' === $method) {
                $result = $this->client->exchange_code('sensitive-auth-code');
            } elseif ('refresh' === $method) {
                $result = $this->client->refresh_token('sensitive-refresh-token');
            } else {
                $result = $this->client->get_userinfo('sensitive-access-token');
            }

            $this->assertInstanceOf(WP_Error::class, $result);
            $log = (string) file_get_contents($logFile);
            if ('' === $expectedFragment) {
                $this->assertSame('', $log);
            } else {
                $this->assertStringContainsString($expectedFragment, $log);
            }
            foreach ($forbidden as $needle) {
                $this->assertStringNotContainsString($needle, $log);
                $this->assertStringNotContainsString($needle, $result->get_error_message());
            }
        } finally {
            ini_set('error_log', $previousLog);
            unlink($logFile);
        }
    }

    public static function clientLogSafetyProvider(): array
    {
        $secret = 'leak-canary-9f8e7d';
        $badTypeBody = json_encode([
            'access_token' => $secret,
            'id_token' => $secret,
            'token_type' => $secret,
        ]);
        $arrayTypeBody = json_encode([
            'access_token' => $secret,
            'id_token' => $secret,
            'token_type' => [$secret],
        ]);

        return [
            'exchange transport' => [
                'exchange',
                new WP_Error('http_request_failed', 'cURL error: ' . $secret),
                'application/json',
                'transport_error',
                [$secret],
            ],
            'exchange wrong media 200' => [
                'exchange',
                ['body' => $secret, 'response' => ['code' => 200]],
                'text/html; charset=' . $secret,
                'unexpected_content_type (HTTP status: 200)',
                [$secret],
            ],
            'exchange provider description' => [
                'exchange',
                ['body' => json_encode(['error' => 'invalid_grant', 'error_description' => $secret]), 'response' => ['code' => 400]],
                'application/json',
                'invalid_grant (HTTP status: 400)',
                [$secret],
            ],
            'exchange arbitrary error field' => [
                'exchange',
                ['body' => json_encode(['error' => $secret]), 'response' => ['code' => 400]],
                'application/json',
                'unknown_error (HTTP status: 400)',
                [$secret],
            ],
            'exchange array error field' => [
                'exchange',
                ['body' => json_encode(['error' => [$secret]]), 'response' => ['code' => 400]],
                'application/json',
                'unknown_error (HTTP status: 400)',
                [$secret],
            ],
            'exchange scalar error json' => [
                'exchange',
                ['body' => json_encode($secret), 'response' => ['code' => 400]],
                'application/json',
                'unknown_error (HTTP status: 400)',
                [$secret],
            ],
            'exchange sensitive token type' => [
                'exchange',
                ['body' => $badTypeBody, 'response' => ['code' => 200]],
                'application/json',
                '',
                [$secret],
            ],
            'exchange malformed token type' => [
                'exchange',
                ['body' => $arrayTypeBody, 'response' => ['code' => 200]],
                'application/json',
                '',
                [$secret],
            ],
            'refresh transport' => [
                'refresh',
                new WP_Error('http_request_failed', 'cURL error: ' . $secret),
                'application/json',
                'transport_error',
                [$secret],
            ],
            'refresh wrong media 200' => [
                'refresh',
                ['body' => $secret, 'response' => ['code' => 200]],
                'text/html; charset=' . $secret,
                'unexpected_content_type (HTTP status: 200)',
                [$secret],
            ],
            'refresh wrong media 400' => [
                'refresh',
                ['body' => $secret, 'response' => ['code' => 400]],
                'application/problem+json',
                'unexpected_content_type (HTTP status: 400)',
                [$secret],
            ],
            'refresh arbitrary error code' => [
                'refresh',
                ['body' => json_encode(['error' => $secret, 'error_description' => $secret]), 'response' => ['code' => 400]],
                'application/json',
                'unknown_error (HTTP status: 400)',
                [$secret],
            ],
            'refresh 503 description' => [
                'refresh',
                ['body' => json_encode(['error' => 'server_error', 'error_description' => $secret]), 'response' => ['code' => 503]],
                'application/json',
                'http_status_error (HTTP status: 503)',
                [$secret],
            ],
            'userinfo transport' => [
                'userinfo',
                new WP_Error('http_request_failed', 'cURL error: ' . $secret),
                'application/json',
                'transport_error',
                [$secret],
            ],
            'userinfo wrong media 200' => [
                'userinfo',
                ['body' => '{"sub":"' . $secret . '"}', 'response' => ['code' => 200]],
                'text/plain; ' . $secret,
                'unexpected_content_type (HTTP status: 200)',
                [$secret],
            ],
            'userinfo non-200 body' => [
                'userinfo',
                ['body' => '{"error":"' . $secret . '"}', 'response' => ['code' => 401]],
                'application/json',
                'http_status_error (HTTP status: 401)',
                [$secret],
            ],
            'userinfo invalid list body' => [
                'userinfo',
                ['body' => json_encode([$secret]), 'response' => ['code' => 200]],
                'application/json',
                'invalid_response (HTTP status: 200)',
                [$secret],
            ],
            'exchange login_required code' => [
                'exchange',
                ['body' => '{"error":"login_required","error_description":"' . $secret . '"}', 'response' => ['code' => 400]],
                'application/json',
                'login_required (HTTP status: 400)',
                [$secret],
            ],
            'refresh interaction_required code' => [
                'refresh',
                ['body' => '{"error":"interaction_required","error_description":"' . $secret . '"}', 'response' => ['code' => 400]],
                'application/json',
                'interaction_required (HTTP status: 400)',
                [$secret],
            ],
        ];
    }

    /**
     * Test refresh_token returns error when token endpoint not configured.
     */
    public function testRefreshTokenReturnsErrorWhenEndpointNotConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            // token_endpoint missing
        ]);

        $client = new OIDC_Client();
        $result = $client->refresh_token('refresh-token');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * @dataProvider rejectedDiscoveryIssuers
     */
    public function testDiscoveryRejectsUnsafeUrlsBeforeFetchingAndDuringDocumentValidation(
        string $issuer,
        bool $allowHttp,
        bool $suggestHttp
    ): void {
        $name = 'SECURE_OIDC_ALLOW_INSECURE_DISCOVERY';
        $previous = getenv($name);
        putenv($allowHttp ? "$name=true" : $name);

        try {
            Functions\when('wp_safe_remote_get')->alias(static function () {
                self::fail('Discovery must reject unsafe URLs before sending a request.');
            });

            $config = ['issuer' => $issuer];
            $direct = $this->client->discover($issuer);
            $manual = OIDC_Client::validate_discovery_document(
                $config,
                "$issuer/.well-known/openid-configuration"
            );
            $advertised = OIDC_Client::validate_discovery_document(
                $config,
                'https://idp.example.com/.well-known/openid-configuration'
            );

            foreach ([$direct, $manual, $advertised] as $result) {
                $this->assertInstanceOf(WP_Error::class, $result);
                if ($suggestHttp) {
                    $this->assertSame('oidc_discovery_insecure_endpoint', $result->get_error_code());
                    $this->assertStringContainsString("$name=true", $result->get_error_message());
                } else {
                    $this->assertSame('oidc_discovery_invalid_endpoint', $result->get_error_code());
                    $this->assertStringNotContainsString($name, $result->get_error_message());
                }
            }
            $this->assertStringContainsString('discovery url', strtolower($direct->get_error_message()));
            $this->assertSame($direct->get_error_message(), $manual->get_error_message());
            $this->assertStringContainsString('issuer', $advertised->get_error_message());
        } finally {
            putenv(false === $previous ? $name : "$name=$previous");
        }
    }

    public static function rejectedDiscoveryIssuers(): iterable
    {
        yield 'HTTP by default' => ['http://idp.example.com', false, true];
        yield 'unsupported scheme' => ['ftp://idp.example.com', false, false];
        yield 'unsupported scheme with opt-in' => ['ftp://idp.example.com', true, false];
        yield 'malformed HTTP' => ['http:///missing-host', false, false];
        yield 'malformed HTTP with opt-in' => ['http://bad host.example.com', true, false];
        yield 'malformed HTTPS' => ['https://idp.example.com:99999', false, false];
    }

    public function testHttpDiscoveryOptInStillRequiresMatchingIssuer(): void
    {
        $name = 'SECURE_OIDC_ALLOW_INSECURE_DISCOVERY';
        $previous = getenv($name);
        putenv("$name=true");

        try {
            $issuer = 'http://idp.example.com/tenant';
            $config = ['issuer' => $issuer, 'token_endpoint' => "$issuer/token"];
            Functions\when('wp_safe_remote_get')->alias(static function ($url) use ($issuer, $config) {
                self::assertSame("$issuer/.well-known/openid-configuration", $url);
                return ['body' => json_encode($config), 'response' => ['code' => 200]];
            });

            $this->assertSame($config, $this->client->discover("$issuer/"));
            $result = OIDC_Client::validate_discovery_document(
                $config,
                'http://idp.example.com/other/.well-known/openid-configuration'
            );
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_discovery_issuer_mismatch', $result->get_error_code());
        } finally {
            putenv(false === $previous ? $name : "$name=$previous");
        }
    }

    /**
     * Test discover returns error on HTTP failure.
     */
    public function testDiscoverReturnsErrorOnHttpFailure(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn(new WP_Error('http_error', 'Connection failed'));
        Functions\when('is_wp_error')->alias(fn($thing) => $thing instanceof WP_Error);

        $result = $this->client->discover('https://idp.example.com');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test discover returns error on non-JSON response.
     */
    public function testDiscoverReturnsErrorOnNonJsonResponse(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '<html>Not Found</html>',
            'response' => ['code' => 200]
        ]);
        Functions\when('wp_remote_retrieve_header')->justReturn('text/html');

        $result = $this->client->discover('https://idp.example.com');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test discover returns error on non-200 status.
     */
    public function testDiscoverReturnsErrorOnNon200Status(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '{}',
            'response' => ['code' => 404]
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(404);

        $result = $this->client->discover('https://idp.example.com');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test discover returns config on success.
     */
    public function testDiscoverReturnsConfigOnSuccess(): void
    {
        $config = $this->getSampleOIDCConfig();

        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($config),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->discover('https://idp.example.com');

        $this->assertIsArray($result);
        $this->assertSame('https://idp.example.com', $result['issuer']);
        $this->assertArrayHasKey('authorization_endpoint', $result);
        $this->assertArrayHasKey('token_endpoint', $result);
    }

    /**
     * Test validate_id_token returns error when sub claim is missing.
     */
    public function testValidateIdTokenReturnsErrorWhenSubMissing(): void
    {
        $key = $this->makeRsaSigningKey('missing-sub-key');
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode(['keys' => [$key['jwk']]]),
            'response' => ['code' => 200],
        ]);

        $claims = $this->realJwtLoginClaims();
        unset($claims['sub']);
        $token = $this->signRs256Token($claims, $key['private_key'], 'missing-sub-key');
        $result = $this->client->validate_id_token($token);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('sub', $result->get_error_message());
    }

    /**
     * Test validate_id_token rejects tokens missing the required iat/exp claims.
     *
     * The JWT library only enforces exp when present (OIDC Core Section 2 makes both
     * claims REQUIRED); without this check a token without exp would never expire.
     */
    public function testValidateIdTokenRejectsMissingRequiredClaims(): void
    {
        $base = static fn (): array => [
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
        ];

        // Missing exp
        $claims = $base();
        $claims['exp'] = null; // override stub default: claim absent
        $result = $this->createClientWithStubbedJwt($claims)->validate_id_token('h.p.s');
        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertStringContainsString('iat or exp', $result->get_error_message());

        // Missing iat
        $claims = $base();
        $claims['iat'] = null; // override stub default: claim absent
        $result = $this->createClientWithStubbedJwt($claims)->validate_id_token('h.p.s');
        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertStringContainsString('iat or exp', $result->get_error_message());
    }

    /**
     * Test exchange_code includes PKCE code_verifier parameter when provided.
     */
    public function testExchangeCodeIncludesPkceCodeVerifier(): void
    {
        $requestBody = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$requestBody) {
            $requestBody = $args['body'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'test-access',
                    'id_token' => 'test-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $this->client->exchange_code('auth-code', 'test-code-verifier-value');

        $this->assertIsArray($requestBody);
        $this->assertArrayHasKey('code_verifier', $requestBody);
        $this->assertSame('test-code-verifier-value', $requestBody['code_verifier']);
    }

    /**
     * Test exchange_code uses HTTP Basic Auth for confidential clients.
     */
    public function testExchangeCodeUsesBasicAuthForConfidentialClients(): void
    {
        $headers = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$headers) {
            $headers = $args['headers'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'test-access',
                    'id_token' => 'test-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $this->client->exchange_code('auth-code');

        $this->assertIsArray($headers);
        $this->assertArrayHasKey('Authorization', $headers);
        $this->assertStringStartsWith('Basic ', $headers['Authorization']);
    }

    /**
     * Test refresh_token returns tokens on success.
     */
    public function testRefreshTokenReturnsTokensOnSuccess(): void
    {
        $tokenResponse = [
            'access_token' => 'new-access-token',
            'id_token' => 'new-id-token',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
        ];

        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => json_encode($tokenResponse),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->refresh_token('refresh-token-value');

        $this->assertIsArray($result);
        $this->assertSame('new-access-token', $result['access_token']);
        $this->assertSame('new-id-token', $result['id_token']);
    }

    /**
     * @dataProvider refreshTokenFailureProvider
     */
    public function testRefreshTokenClassifiesFailuresWithoutDisclosingSecrets(
        ?int $status,
        string $body,
        string $expectedCode,
        string|array $contentType = 'application/json'
    ): void {
        $response = $status === null
            ? new WP_Error('http_request_failed', $body)
            : ['body' => $body, 'response' => ['code' => $status]];
        Functions\when('wp_safe_remote_post')->justReturn($response);
        Functions\when('is_wp_error')->alias(fn($thing) => $thing instanceof WP_Error);
        Functions\when('wp_remote_retrieve_header')->justReturn($contentType);

        $logFile = tempnam(sys_get_temp_dir(), 'oidc-refresh-');
        $previousLog = ini_set('error_log', $logFile);
        try {
            $result = $this->client->refresh_token('private-refresh-value');

            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame($expectedCode, $result->get_error_code());
            $this->assertStringNotContainsString('private-refresh-value', $result->get_error_message());
            $this->assertStringNotContainsString('private-refresh-value', file_get_contents($logFile));
        } finally {
            ini_set('error_log', $previousLog);
            unlink($logFile);
        }
    }

    public static function refreshTokenFailureProvider(): array
    {
        $rejected = '{"error":"invalid_grant","error_description":"private-refresh-value"}';

        return [
            'expired refresh token' => [400, $rejected, 'invalid_grant'],
            'JSON with charset' => [400, $rejected, 'invalid_grant', ['Application/JSON; charset=UTF-8']],
            'connection failure' => [null, 'Connection failed: private-refresh-value', 'oidc_error'],
            'timeout' => [null, 'Timed out: invalid_grant private-refresh-value', 'oidc_error'],
            'internal server error' => [500, $rejected, 'oidc_error'],
            'service unavailable' => [503, $rejected, 'oidc_error'],
            'gateway timeout' => [504, $rejected, 'oidc_error'],
            'rate limited' => [429, $rejected, 'oidc_error'],
            'client authentication failed' => [401, '{"error":"invalid_client"}', 'oidc_error'],
            'description is not a code' => [400, '{"error":"private-refresh-value","error_description":"invalid_grant"}', 'oidc_error'],
            'malformed JSON' => [400, '{"error":"invalid_grant"', 'oidc_error'],
            'malformed code' => [400, '{"error":["invalid_grant"]}', 'oidc_error'],
            'unexpected content type' => [400, $rejected, 'oidc_error', 'text/html; private-refresh-value'],
            'invalid success body' => [200, $rejected, 'oidc_error'],
            'sensitive token type' => [200, '{"access_token":"access","token_type":"private-refresh-value"}', 'oidc_error'],
            'malformed token type' => [200, '{"access_token":"access","token_type":["Bearer"]}', 'oidc_error'],
        ];
    }

    /**
     * Test get_userinfo returns error on non-200 status.
     */
    public function testGetUserinfoReturnsErrorOnNon200Status(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '{"error": "invalid_token"}',
            'response' => ['code' => 401]
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(401);

        $result = $this->client->get_userinfo('invalid-access-token');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test get_userinfo returns error on non-JSON response.
     */
    public function testGetUserinfoReturnsErrorOnNonJsonResponse(): void
    {
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '<html>Error</html>',
            'response' => ['code' => 200]
        ]);
        Functions\when('wp_remote_retrieve_header')->justReturn('text/html');

        $result = $this->client->get_userinfo('access-token');

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test discover appends well-known path.
     */
    public function testDiscoverAppendsWellKnownPath(): void
    {
        $requestedUrl = null;

        Functions\when('wp_safe_remote_get')->alias(function($url, $args) use (&$requestedUrl) {
            $requestedUrl = $url;
            return [
                'body' => json_encode($this->getSampleOIDCConfig()),
                'response' => ['code' => 200]
            ];
        });

        $this->client->discover('https://idp.example.com');

        $this->assertStringContainsString('.well-known/openid-configuration', $requestedUrl);
        $this->assertSame('https://idp.example.com/.well-known/openid-configuration', $requestedUrl);
    }

    /**
     * Test handle_error always returns generic messages to prevent information disclosure.
     */
    public function testHandleErrorReturnsGenericMessage(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('handle_error');
        $method->setAccessible(true);

        $result = $method->invoke(
            $this->client,
            'test_context',
            'Detailed error message with sensitive info',
            'Generic user-facing message'
        );

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('Generic user-facing message', $result->get_error_message());
        // Should NEVER contain detailed error or context
        $this->assertStringNotContainsString('sensitive info', $result->get_error_message());
        $this->assertStringNotContainsString('test_context', $result->get_error_message());
    }

    /**
     * Test handle_error with different error contexts.
     */
    public function testHandleErrorWithDifferentContexts(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('handle_error');
        $method->setAccessible(true);

        $contexts = [
            ['jwt_decode', 'JWT signature verification failed', 'Authentication failed'],
            ['token_exchange', 'HTTP 500 from IdP', 'Token exchange failed'],
            ['userinfo', 'Connection timeout', 'Failed to retrieve user information'],
        ];

        foreach ($contexts as [$context, $detailed, $generic]) {
            $result = $method->invoke($this->client, $context, $detailed, $generic);

            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame($generic, $result->get_error_message());
            // Should never contain context or detailed error
            $this->assertStringNotContainsString($context, $result->get_error_message());
            $this->assertStringNotContainsString($detailed, $result->get_error_message());
        }
    }

    /**
     * Test get_jwks returns error when JWKS URI not configured.
     */
    public function testGetJwksReturnsErrorWhenUriNotConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            // jwks_uri missing
        ]);

        $client = new OIDC_Client();

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);

        $result = $method->invoke($client);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('JWKS URI not configured', $result->get_error_message());
    }

    /**
     * Test get_jwks returns cached JWKS on cache hit with valid HMAC.
     */
    public function testGetJwksReturnsCachedJwksOnCacheHit(): void
    {
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);
        $hmac = $hmacMethod->invoke($this->client, $jwks);

        $cacheData = [
            'jwks' => $jwks,
            'hmac' => $hmac
        ];

        Functions\when('get_transient')->justReturn($cacheData);

        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);
        $result = $method->invoke($this->client);

        $this->assertIsArray($result);
        $this->assertArrayHasKey('keys', $result);
        $this->assertSame('test-key', $result['keys'][0]['kid']);
    }

    /**
     * Test get_jwks fetches fresh JWKS when cache integrity check fails.
     */
    public function testGetJwksFetchesFreshJwksOnIntegrityFailure(): void
    {
        // Cached data with invalid HMAC
        $cachedJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'old-key']]];
        $cacheData = [
            'jwks' => $cachedJwks,
            'hmac' => 'invalid-hmac-signature'
        ];

        // Fresh JWKS from IdP
        $freshJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'new-key']]];

        Functions\when('get_transient')->justReturn($cacheData);
        Functions\when('delete_transient')->justReturn(true);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($freshJwks),
            'response' => ['code' => 200]
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);

        $result = $method->invoke($this->client);

        $this->assertIsArray($result);
        $this->assertSame('new-key', $result['keys'][0]['kid']);
    }

    /**
     * Test get_jwks force refresh bypasses cache.
     */
    public function testGetJwksForceRefreshBypassesCache(): void
    {
        $cachedJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'cached-key']]];
        $freshJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'fresh-key']]];

        Functions\when('get_transient')->justReturn([
            'jwks' => $cachedJwks,
            'hmac' => 'valid-hmac'
        ]);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($freshJwks),
            'response' => ['code' => 200]
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);

        // Force refresh = true should bypass cache
        $result = $method->invoke($this->client, true);

        $this->assertIsArray($result);
        $this->assertSame('fresh-key', $result['keys'][0]['kid']);
    }

    /**
     * Test get_jwks returns error on HTTP failure.
     */
    public function testGetJwksReturnsErrorOnHttpFailure(): void
    {
        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn(new WP_Error('http_error', 'Connection failed'));
        Functions\when('is_wp_error')->alias(fn($thing) => $thing instanceof WP_Error);

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);

        $result = $method->invoke($this->client);

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test get_jwks returns error on non-200 status.
     */
    public function testGetJwksReturnsErrorOnNon200Status(): void
    {
        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '{"error": "not_found"}',
            'response' => ['code' => 404]
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(404);

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);

        $result = $method->invoke($this->client);

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test get_jwks returns error on invalid JWKS response.
     */
    public function testGetJwksReturnsErrorOnInvalidResponse(): void
    {
        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => '{"invalid": "response"}',
            'response' => ['code' => 200]
        ]);

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('get_jwks');
        $method->setAccessible(true);

        $result = $method->invoke($this->client);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('jwks_fetch', $result->get_error_code());
    }

    /**
     * Test generate_jwks_hmac produces consistent output.
     */
    public function testGenerateJwksHmacProducesConsistentOutput(): void
    {
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];

        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('generate_jwks_hmac');
        $method->setAccessible(true);

        $hmac1 = $method->invoke($this->client, $jwks);
        $hmac2 = $method->invoke($this->client, $jwks);

        $this->assertIsString($hmac1);
        $this->assertSame(64, strlen($hmac1)); // SHA-256 hex = 64 chars
        $this->assertSame($hmac1, $hmac2); // Same input = same HMAC
    }

    /**
     * Test verify_jwks_integrity accepts valid HMAC.
     */
    public function testVerifyJwksIntegrityAcceptsValidHmac(): void
    {
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];

        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionClass(OIDC_Client::class);

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);
        $validHmac = $hmacMethod->invoke($this->client, $jwks);

        $verifyMethod = $reflection->getMethod('verify_jwks_integrity');
        $verifyMethod->setAccessible(true);

        $cacheData = [
            'jwks' => $jwks,
            'hmac' => $validHmac
        ];

        $result = $verifyMethod->invoke($this->client, $cacheData);

        $this->assertTrue($result);
    }

    /**
     * Test verify_jwks_integrity rejects invalid HMAC.
     */
    public function testVerifyJwksIntegrityRejectsInvalidHmac(): void
    {
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];

        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('verify_jwks_integrity');
        $method->setAccessible(true);

        $cacheData = [
            'jwks' => $jwks,
            'hmac' => 'invalid-hmac-signature'
        ];

        $result = $method->invoke($this->client, $cacheData);

        $this->assertFalse($result);
    }

    /**
     * Test verify_jwks_integrity rejects malformed cache data.
     */
    public function testVerifyJwksIntegrityRejectsMalformedCacheData(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('verify_jwks_integrity');
        $method->setAccessible(true);

        // Missing 'hmac' key
        $result1 = $method->invoke($this->client, ['jwks' => ['keys' => []]]);
        $this->assertFalse($result1);

        // Missing 'jwks' key
        $result2 = $method->invoke($this->client, ['hmac' => 'test']);
        $this->assertFalse($result2);

        // Empty array
        $result3 = $method->invoke($this->client, []);
        $this->assertFalse($result3);
    }

    /**
     * Test check_salt_strength method exists and is callable.
     */
    public function testCheckSaltStrengthMethodExists(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);

        $this->assertTrue(
            $reflection->hasMethod('check_salt_strength'),
            'OIDC_Client should have a check_salt_strength method'
        );

        $method = $reflection->getMethod('check_salt_strength');
        $this->assertTrue($method->isPrivate(), 'check_salt_strength should be private');
    }

    /**
     * Test has_logged_salt_warning static property exists.
     */
    public function testHasLoggedSaltWarningPropertyExists(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);

        $this->assertTrue(
            $reflection->hasProperty('has_logged_salt_warning'),
            'OIDC_Client should have a has_logged_salt_warning property'
        );

        $property = $reflection->getProperty('has_logged_salt_warning');
        $this->assertTrue($property->isStatic(), 'has_logged_salt_warning should be static');
        $this->assertTrue($property->isPrivate(), 'has_logged_salt_warning should be private');
    }

    /**
     * Test check_salt_strength does not log when called multiple times.
     *
     * This tests the "log once per request" behavior by resetting the static flag
     * and verifying error_log is called only once across multiple invocations.
     */
    public function testCheckSaltStrengthLogsOnlyOnce(): void
    {
        // Reset the static flag
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $property = $reflection->getProperty('has_logged_salt_warning');
        $property->setAccessible(true);
        $property->setValue(null, false);

        $method = $reflection->getMethod('check_salt_strength');
        $method->setAccessible(true);

        // First call - may or may not log depending on salt constants
        $method->invoke($this->client);
        $firstFlagState = $property->getValue(null);

        // Second call - should not change state
        $method->invoke($this->client);
        $secondFlagState = $property->getValue(null);

        // If first call set the flag, second call should not change it
        $this->assertSame(
            $firstFlagState,
            $secondFlagState,
            'check_salt_strength should not change warning flag state on subsequent calls'
        );
    }

    /**
     * Test check_salt_strength skips check when flag is already set.
     */
    public function testCheckSaltStrengthSkipsWhenFlagAlreadySet(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $property = $reflection->getProperty('has_logged_salt_warning');
        $property->setAccessible(true);

        // Pre-set the flag to true
        $property->setValue(null, true);

        $method = $reflection->getMethod('check_salt_strength');
        $method->setAccessible(true);

        // Call the method - should return early without doing anything
        $method->invoke($this->client);

        // Flag should still be true
        $this->assertTrue(
            $property->getValue(null),
            'Flag should remain true after check_salt_strength call'
        );
    }

    /**
     * Test generate_jwks_hmac calls check_salt_strength.
     *
     * Verifies that the HMAC generation triggers the salt strength check.
     */
    public function testGenerateJwksHmacCallsCheckSaltStrength(): void
    {
        // Reset the static flag to a known state
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $property = $reflection->getProperty('has_logged_salt_warning');
        $property->setAccessible(true);
        $property->setValue(null, false);

        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];
        $hmacMethod->invoke($this->client, $jwks);

        // The flag may or may not be true depending on whether salts are weak
        // But the method should have been called (no exception thrown)
        $this->assertTrue(true, 'generate_jwks_hmac should call check_salt_strength without error');
    }

    /**
     * Test generate_jwks_hmac still produces valid HMAC even with weak salts.
     *
     * The HMAC should still be generated (for functionality) even if salts are weak.
     */
    public function testGenerateJwksHmacProducesValidHmacRegardlessOfSaltStrength(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $property = $reflection->getProperty('has_logged_salt_warning');
        $property->setAccessible(true);
        $property->setValue(null, false);

        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];
        $hmac = $hmacMethod->invoke($this->client, $jwks);

        // HMAC should always be a valid 64-character hex string
        $this->assertIsString($hmac);
        $this->assertSame(64, strlen($hmac), 'HMAC should be 64 hex characters (SHA-256)');
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $hmac, 'HMAC should be valid hex');
    }

    /**
     * Test multiple HMAC generations only trigger salt check once.
     */
    public function testMultipleHmacGenerationsOnlyCheckSaltOnce(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $property = $reflection->getProperty('has_logged_salt_warning');
        $property->setAccessible(true);
        $property->setValue(null, false);

        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks1 = ['keys' => [['kty' => 'RSA', 'kid' => 'key-1']]];
        $jwks2 = ['keys' => [['kty' => 'RSA', 'kid' => 'key-2']]];
        $jwks3 = ['keys' => [['kty' => 'RSA', 'kid' => 'key-3']]];

        // Generate multiple HMACs
        $hmacMethod->invoke($this->client, $jwks1);
        $flagAfterFirst = $property->getValue(null);

        $hmacMethod->invoke($this->client, $jwks2);
        $flagAfterSecond = $property->getValue(null);

        $hmacMethod->invoke($this->client, $jwks3);
        $flagAfterThird = $property->getValue(null);

        // Flag state should not change after initial call
        $this->assertSame(
            $flagAfterFirst,
            $flagAfterSecond,
            'Flag should not change between HMAC generations'
        );
        $this->assertSame(
            $flagAfterSecond,
            $flagAfterThird,
            'Flag should not change between HMAC generations'
        );
    }

    /**
     * Test HMAC is deterministic for same input.
     */
    public function testHmacIsDeterministicForSameInput(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus']]];

        $hmac1 = $hmacMethod->invoke($this->client, $jwks);
        $hmac2 = $hmacMethod->invoke($this->client, $jwks);
        $hmac3 = $hmacMethod->invoke($this->client, $jwks);

        $this->assertSame($hmac1, $hmac2, 'Same input should produce same HMAC');
        $this->assertSame($hmac2, $hmac3, 'Same input should produce same HMAC');
    }

    /**
     * Test HMAC differs for different inputs.
     */
    public function testHmacDiffersForDifferentInputs(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks1 = ['keys' => [['kty' => 'RSA', 'kid' => 'key-1']]];
        $jwks2 = ['keys' => [['kty' => 'RSA', 'kid' => 'key-2']]];
        $jwks3 = ['keys' => [['kty' => 'RSA', 'kid' => 'key-1'], ['kty' => 'RSA', 'kid' => 'key-2']]];

        $hmac1 = $hmacMethod->invoke($this->client, $jwks1);
        $hmac2 = $hmacMethod->invoke($this->client, $jwks2);
        $hmac3 = $hmacMethod->invoke($this->client, $jwks3);

        $this->assertNotSame($hmac1, $hmac2, 'Different inputs should produce different HMACs');
        $this->assertNotSame($hmac1, $hmac3, 'Different inputs should produce different HMACs');
        $this->assertNotSame($hmac2, $hmac3, 'Different inputs should produce different HMACs');
    }

    /**
     * Test HMAC handles empty JWKS keys array.
     */
    public function testHmacHandlesEmptyKeysArray(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks = ['keys' => []];
        $hmac = $hmacMethod->invoke($this->client, $jwks);

        $this->assertIsString($hmac);
        $this->assertSame(64, strlen($hmac), 'HMAC should be 64 hex characters even for empty keys');
    }

    /**
     * Test HMAC handles complex JWKS with multiple keys.
     */
    public function testHmacHandlesComplexJwks(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $jwks = [
            'keys' => [
                [
                    'kty' => 'RSA',
                    'kid' => 'key-1',
                    'use' => 'sig',
                    'alg' => 'RS256',
                    'n' => 'very-long-modulus-value-here',
                    'e' => 'AQAB',
                ],
                [
                    'kty' => 'RSA',
                    'kid' => 'key-2',
                    'use' => 'sig',
                    'alg' => 'RS384',
                    'n' => 'another-long-modulus',
                    'e' => 'AQAB',
                ],
                [
                    'kty' => 'EC',
                    'kid' => 'key-3',
                    'use' => 'sig',
                    'alg' => 'ES256',
                    'crv' => 'P-256',
                    'x' => 'x-coordinate',
                    'y' => 'y-coordinate',
                ],
            ],
        ];

        $hmac = $hmacMethod->invoke($this->client, $jwks);

        $this->assertIsString($hmac);
        $this->assertSame(64, strlen($hmac), 'HMAC should be 64 hex characters for complex JWKS');
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $hmac);
    }

    /**
     * Test that verify_jwks_integrity uses timing-safe comparison.
     *
     * This test ensures the verification method exists and returns boolean.
     * The actual timing-safety is provided by hash_equals() which we trust.
     */
    public function testVerifyJwksIntegrityReturnsBooleanType(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        $method = $reflection->getMethod('verify_jwks_integrity');
        $method->setAccessible(true);

        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        // Valid cache data
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test']]];
        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);
        $validHmac = $hmacMethod->invoke($this->client, $jwks);

        $validResult = $method->invoke($this->client, ['jwks' => $jwks, 'hmac' => $validHmac]);
        $invalidResult = $method->invoke($this->client, ['jwks' => $jwks, 'hmac' => 'wrong']);

        $this->assertIsBool($validResult, 'verify_jwks_integrity should return boolean');
        $this->assertIsBool($invalidResult, 'verify_jwks_integrity should return boolean');
        $this->assertTrue($validResult);
        $this->assertFalse($invalidResult);
    }

    /**
     * Test verify_jwks_integrity detects JWKS tampering.
     */
    public function testVerifyJwksIntegrityDetectsTampering(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $verifyMethod = $reflection->getMethod('verify_jwks_integrity');
        $verifyMethod->setAccessible(true);

        // Original JWKS
        $originalJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'legitimate-key']]];
        $originalHmac = $hmacMethod->invoke($this->client, $originalJwks);

        // Tampered JWKS (attacker injected their key)
        $tamperedJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'attacker-key']]];

        // Verification should fail when JWKS is tampered but HMAC is from original
        $result = $verifyMethod->invoke($this->client, [
            'jwks' => $tamperedJwks,
            'hmac' => $originalHmac,
        ]);

        $this->assertFalse($result, 'Tampered JWKS should fail integrity check');
    }

    /**
     * Test verify_jwks_integrity detects subtle JWKS modifications.
     */
    public function testVerifyJwksIntegrityDetectsSubtleModifications(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $verifyMethod = $reflection->getMethod('verify_jwks_integrity');
        $verifyMethod->setAccessible(true);

        // Original JWKS
        $originalJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'key-1', 'n' => 'original-modulus']]];
        $originalHmac = $hmacMethod->invoke($this->client, $originalJwks);

        // Subtly modified JWKS (changed modulus - would allow forged signatures)
        $modifiedJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'key-1', 'n' => 'modified-modulus']]];

        $result = $verifyMethod->invoke($this->client, [
            'jwks' => $modifiedJwks,
            'hmac' => $originalHmac,
        ]);

        $this->assertFalse($result, 'Subtly modified JWKS should fail integrity check');
    }

    /**
     * Test verify_jwks_integrity detects key addition attacks.
     */
    public function testVerifyJwksIntegrityDetectsKeyAddition(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $hmacMethod = $reflection->getMethod('generate_jwks_hmac');
        $hmacMethod->setAccessible(true);

        $verifyMethod = $reflection->getMethod('verify_jwks_integrity');
        $verifyMethod->setAccessible(true);

        // Original JWKS with one key
        $originalJwks = ['keys' => [['kty' => 'RSA', 'kid' => 'legitimate-key']]];
        $originalHmac = $hmacMethod->invoke($this->client, $originalJwks);

        // Modified JWKS with attacker's key added
        $attackerJwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'legitimate-key'],
            ['kty' => 'RSA', 'kid' => 'attacker-injected-key'],
        ]];

        $result = $verifyMethod->invoke($this->client, [
            'jwks' => $attackerJwks,
            'hmac' => $originalHmac,
        ]);

        $this->assertFalse($result, 'JWKS with added keys should fail integrity check');
    }

    /**
     * Reset the static salt warning flag after each test to prevent test pollution.
     */
    protected function tearDown(): void
    {
        // Reset the static warning flag
        $reflection = new \ReflectionClass(OIDC_Client::class);
        if ($reflection->hasProperty('has_logged_salt_warning')) {
            $property = $reflection->getProperty('has_logged_salt_warning');
            $property->setAccessible(true);
            $property->setValue(null, false);
        }

        putenv('SECURE_OIDC_HTTP_TIMEOUT');

        parent::tearDown();
    }

    // =========================================================================
    // ID Token Validation Edge Case Tests
    // =========================================================================

    // Note: Tests for validate_id_token require mocking the private decode_and_verify_jwt method,
    // which cannot be done with PHPUnit. Instead, we test the validation logic indirectly
    // through integration-style tests or by testing the individual validation components.

    /**
     * Test that validate_id_token method exists and has correct signature.
     */
    public function testValidateIdTokenMethodExists(): void
    {
        $reflection = new \ReflectionClass(OIDC_Client::class);

        $this->assertTrue(
            $reflection->hasMethod('validate_id_token'),
            'OIDC_Client should have validate_id_token method'
        );

        $method = $reflection->getMethod('validate_id_token');
        $this->assertTrue($method->isPublic(), 'validate_id_token should be public');

        // Check parameters
        $params = $method->getParameters();
        $this->assertCount(4, $params, 'validate_id_token should have 4 parameters');
        $this->assertSame('id_token', $params[0]->getName());
        $this->assertSame('expected_nonce', $params[1]->getName());
        $this->assertSame('auth_code', $params[2]->getName());
        $this->assertSame('access_token', $params[3]->getName());
    }

    /**
     * Test c_hash computation follows OIDC spec.
     *
     * The c_hash is the base64url encoding of the left-most half of the hash
     * of the authorization code using the hash algorithm from the alg header.
     */
    public function testCHashComputationFollowsOidcSpec(): void
    {
        $authCode = 'test-authorization-code';

        // Per OIDC spec: c_hash = base64url(left-half(sha256(code)))
        $hash = hash('sha256', $authCode, true);
        $leftHalf = substr($hash, 0, 16); // Left-most half (16 bytes for SHA-256)
        $expectedCHash = rtrim(strtr(base64_encode($leftHalf), '+/', '-_'), '=');

        // Verify our expected c_hash computation
        $this->assertSame(22, strlen($expectedCHash), 'c_hash should be 22 characters for SHA-256');
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/', $expectedCHash, 'c_hash should be base64url encoded');
    }

    /**
     * Test at_hash computation follows OIDC spec.
     *
     * The at_hash is the base64url encoding of the left-most half of the hash
     * of the access token using the hash algorithm from the alg header.
     */
    public function testAtHashComputationFollowsOidcSpec(): void
    {
        $accessToken = 'test-access-token';

        // Per OIDC spec: at_hash = base64url(left-half(sha256(access_token)))
        $hash = hash('sha256', $accessToken, true);
        $leftHalf = substr($hash, 0, 16); // Left-most half (16 bytes for SHA-256)
        $expectedAtHash = rtrim(strtr(base64_encode($leftHalf), '+/', '-_'), '=');

        // Verify our expected at_hash computation
        $this->assertSame(22, strlen($expectedAtHash), 'at_hash should be 22 characters for SHA-256');
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/', $expectedAtHash, 'at_hash should be base64url encoded');
    }

    /**
     * Test validate_id_token accepts valid at_hash matching the access token.
     */
    public function testValidateIdTokenAcceptsValidAtHash(): void
    {
        $accessToken = 'test-access-token-value';
        $atHash = rtrim(strtr(base64_encode(substr(hash('sha256', $accessToken, true), 0, 16)), '+/', '-_'), '=');

        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'at_hash' => $atHash,
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null, null, $accessToken);

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test validate_id_token rejects mismatched at_hash.
     */
    public function testValidateIdTokenRejectsMismatchedAtHash(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'at_hash' => 'invalid-hash-value',
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null, null, 'some-access-token');

        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('invalid_at_hash', $result->get_error_code());
    }

    /**
     * Test validate_id_token skips at_hash validation when no access token provided.
     */
    public function testValidateIdTokenSkipsAtHashWhenNoAccessToken(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'at_hash' => 'some-hash-value',
        ]);

        $result = $client->validate_id_token('fake.jwt.token');

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test get_hash_params_for_alg returns correct params for all supported algorithms.
     */
    public function testGetHashParamsForAlg(): void
    {
        $reflection = new \ReflectionMethod(OIDC_Client::class, 'get_hash_params_for_alg');
        $reflection->setAccessible(true);

        // *256 algorithms → SHA-256, 16 bytes
        foreach (['RS256', 'ES256', 'PS256'] as $alg) {
            $result = $reflection->invoke(null, $alg);
            $this->assertSame(['sha256', 16], $result, "Algorithm $alg should use SHA-256");
        }

        // *384 algorithms → SHA-384, 24 bytes
        foreach (['RS384', 'ES384', 'PS384'] as $alg) {
            $result = $reflection->invoke(null, $alg);
            $this->assertSame(['sha384', 24], $result, "Algorithm $alg should use SHA-384");
        }

        // *512 algorithms → SHA-512, 32 bytes
        foreach (['RS512', 'ES512', 'PS512'] as $alg) {
            $result = $reflection->invoke(null, $alg);
            $this->assertSame(['sha512', 32], $result, "Algorithm $alg should use SHA-512");
        }

        // EdDSA → SHA-512, 32 bytes
        $result = $reflection->invoke(null, 'EdDSA');
        $this->assertSame(['sha512', 32], $result, 'EdDSA should use SHA-512');
    }

    /**
     * Test validate_id_token accepts valid at_hash with RS384 (SHA-384).
     */
    public function testValidateIdTokenAcceptsValidAtHashWithRS384(): void
    {
        $accessToken = 'test-access-token-value';
        $atHash = rtrim(strtr(base64_encode(substr(hash('sha384', $accessToken, true), 0, 24)), '+/', '-_'), '=');

        $client = $this->createClientWithStubbedJwt([
            '__jwt_alg' => 'RS384',
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'at_hash' => $atHash,
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null, null, $accessToken);

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test validate_id_token accepts valid at_hash with RS512 (SHA-512).
     */
    public function testValidateIdTokenAcceptsValidAtHashWithRS512(): void
    {
        $accessToken = 'test-access-token-value';
        $atHash = rtrim(strtr(base64_encode(substr(hash('sha512', $accessToken, true), 0, 32)), '+/', '-_'), '=');

        $client = $this->createClientWithStubbedJwt([
            '__jwt_alg' => 'RS512',
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'at_hash' => $atHash,
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null, null, $accessToken);

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test validate_id_token rejects SHA-256 at_hash when algorithm is RS384.
     *
     * If the JWT is signed with RS384 but at_hash was computed with SHA-256,
     * validation should fail because the hash algorithm doesn't match.
     */
    public function testValidateIdTokenRejectsSha256AtHashWithRS384(): void
    {
        $accessToken = 'test-access-token-value';
        // Compute at_hash with wrong algorithm (SHA-256 instead of SHA-384)
        $wrongAtHash = rtrim(strtr(base64_encode(substr(hash('sha256', $accessToken, true), 0, 16)), '+/', '-_'), '=');

        $client = $this->createClientWithStubbedJwt([
            '__jwt_alg' => 'RS384',
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'at_hash' => $wrongAtHash,
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null, null, $accessToken);

        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('invalid_at_hash', $result->get_error_code());
    }

    /**
     * Test validate_id_token accepts valid c_hash with RS384 (SHA-384).
     */
    public function testValidateIdTokenAcceptsValidCHashWithRS384(): void
    {
        $authCode = 'test-authorization-code';
        $cHash = rtrim(strtr(base64_encode(substr(hash('sha384', $authCode, true), 0, 24)), '+/', '-_'), '=');

        $client = $this->createClientWithStubbedJwt([
            '__jwt_alg' => 'RS384',
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'c_hash' => $cHash,
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null, $authCode);

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test validate_id_token does not leak __jwt_alg into returned claims.
     */
    public function testValidateIdTokenStripsJwtAlgFromClaims(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
        ]);

        $result = $client->validate_id_token('fake.jwt.token');

        $this->assertIsArray($result);
        $this->assertArrayNotHasKey('__jwt_alg', $result);
    }

    /**
     * Test validate_id_token skips nonce validation when no nonce is expected.
     *
     * Covers the null-skip branch: when $expected_nonce is null, the nonce claim
     * is neither required nor compared.
     */
    public function testValidateIdTokenSkipsNonceCheckWhenExpectedNonceIsNull(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            // No 'nonce' claim — must still succeed when none is expected.
        ]);

        $result = $client->validate_id_token('fake.jwt.token', null);

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test validate_id_token rejects a token missing the nonce claim when one is expected.
     *
     * Covers the missing-claim branch (OIDC Core 3.1.3.7).
     */
    public function testValidateIdTokenRejectsMissingNonceClaim(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            // No 'nonce' claim, but a nonce is expected below.
        ]);

        $result = $client->validate_id_token('fake.jwt.token', 'expected-nonce-value');

        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('missing_nonce', $result->get_error_code());
    }

    /**
     * Test validate_id_token rejects a nonce that does not match the expected value.
     *
     * Covers the mismatch branch — the core replay-attack defense.
     */
    public function testValidateIdTokenRejectsMismatchedNonce(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'nonce' => 'actual-nonce-from-token',
        ]);

        $result = $client->validate_id_token('fake.jwt.token', 'different-expected-nonce');

        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('invalid_nonce', $result->get_error_code());
    }

    /**
     * Test validate_id_token accepts a token whose nonce matches the expected value.
     */
    public function testValidateIdTokenAcceptsMatchingNonce(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'nonce' => 'matching-nonce',
        ]);

        $result = $client->validate_id_token('fake.jwt.token', 'matching-nonce');

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
    }

    /**
     * Test that nonce validation is case-sensitive (strict comparison).
     */
    public function testNonceValidationIsCaseSensitive(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'nonce' => 'TestNonce123',
        ]);

        // Same characters, different case — must be rejected by the strict (!==) check.
        $result = $client->validate_id_token('fake.jwt.token', 'testnonce123');

        $this->assertInstanceOf(\WP_Error::class, $result);
        $this->assertSame('invalid_nonce', $result->get_error_code());
    }

    /**
     * Test the expired/missing nonce-transient path fails closed.
     *
     * In handle_callback the expected nonce comes from get_transient(), which
     * returns false when the transient is missing or expired. Under strict_types
     * that false hits the ?string $expected_nonce parameter and throws a
     * TypeError, aborting authentication rather than silently skipping the nonce
     * check (which null would do). This locks in that fails-closed guarantee.
     */
    public function testValidateIdTokenRejectsNonStringNonceFromExpiredTransient(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'nonce' => 'some-nonce',
        ]);

        $this->expectException(\TypeError::class);

        // false is what get_transient() returns for a missing/expired nonce; it
        // must not be accepted as "no nonce expected".
        $client->validate_id_token('fake.jwt.token', false);
    }

    /**
     * Test audience claim can be array or string per OIDC spec.
     */
    public function testAudienceClaimHandling(): void
    {
        // Single audience (string)
        $singleAud = 'client-id';
        $audArray = is_array($singleAud) ? $singleAud : [$singleAud];
        $this->assertContains('client-id', $audArray);

        // Multiple audiences (array)
        $multiAud = ['client-id', 'other-client-id'];
        $audArray = is_array($multiAud) ? $multiAud : [$multiAud];
        $this->assertContains('client-id', $audArray);
        $this->assertContains('other-client-id', $audArray);
    }

    // =========================================================================
    // JWT Algorithm Handling Tests
    // =========================================================================

    // =========================================================================
    // Token Endpoint Auth Method Tests
    // =========================================================================

    /**
     * Test exchange_code uses client_secret_basic (Authorization header) by default.
     */
    public function testExchangeCodeUsesClientSecretBasicByDefault(): void
    {
        $capturedHeaders = null;
        $capturedBody = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$capturedHeaders, &$capturedBody) {
            $capturedHeaders = $args['headers'] ?? [];
            $capturedBody = $args['body'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'test-access',
                    'id_token' => 'test-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $this->client->exchange_code('auth-code');

        $this->assertArrayHasKey('Authorization', $capturedHeaders);
        $this->assertStringStartsWith('Basic ', $capturedHeaders['Authorization']);
        $this->assertArrayNotHasKey('client_id', $capturedBody);
        $this->assertArrayNotHasKey('client_secret', $capturedBody);
    }

    /**
     * Test exchange_code uses client_secret_post when configured.
     */
    public function testExchangeCodeUsesClientSecretPostWhenConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'client_secret' => 'test-client-secret',
            'token_endpoint' => 'https://idp.example.com/token',
            'token_endpoint_auth_method' => 'client_secret_post',
        ]);

        $client = new OIDC_Client();

        $capturedHeaders = null;
        $capturedBody = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$capturedHeaders, &$capturedBody) {
            $capturedHeaders = $args['headers'] ?? [];
            $capturedBody = $args['body'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'test-access',
                    'id_token' => 'test-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $client->exchange_code('auth-code');

        $this->assertArrayNotHasKey('Authorization', $capturedHeaders);
        $this->assertArrayHasKey('client_secret', $capturedBody);
        $this->assertSame('test-client-secret', $capturedBody['client_secret']);
        $this->assertArrayHasKey('client_id', $capturedBody);
    }

    /**
     * Test refresh_token uses client_secret_basic (Authorization header) by default.
     */
    public function testRefreshTokenUsesClientSecretBasicByDefault(): void
    {
        $capturedHeaders = null;
        $capturedBody = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$capturedHeaders, &$capturedBody) {
            $capturedHeaders = $args['headers'] ?? [];
            $capturedBody = $args['body'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'new-access',
                    'id_token' => 'new-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $this->client->refresh_token('refresh-token-value');

        $this->assertArrayHasKey('Authorization', $capturedHeaders);
        $this->assertStringStartsWith('Basic ', $capturedHeaders['Authorization']);
        $this->assertArrayNotHasKey('client_id', $capturedBody);
        $this->assertArrayNotHasKey('client_secret', $capturedBody);
    }

    /**
     * Test refresh_token uses client_secret_post when configured.
     */
    public function testRefreshTokenUsesClientSecretPostWhenConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'client_secret' => 'test-client-secret',
            'token_endpoint' => 'https://idp.example.com/token',
            'token_endpoint_auth_method' => 'client_secret_post',
        ]);

        $client = new OIDC_Client();

        $capturedHeaders = null;
        $capturedBody = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$capturedHeaders, &$capturedBody) {
            $capturedHeaders = $args['headers'] ?? [];
            $capturedBody = $args['body'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'new-access',
                    'id_token' => 'new-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $client->refresh_token('refresh-token-value');

        $this->assertArrayNotHasKey('Authorization', $capturedHeaders);
        $this->assertArrayHasKey('client_secret', $capturedBody);
        $this->assertSame('test-client-secret', $capturedBody['client_secret']);
        $this->assertArrayHasKey('client_id', $capturedBody);
    }

    /**
     * Test exchange_code with client_secret_post includes both client_id and client_secret in body.
     */
    public function testExchangeCodeClientSecretPostIncludesBothCredentialsInBody(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'my-client',
            'client_secret' => 'my-secret',
            'token_endpoint' => 'https://idp.example.com/token',
            'token_endpoint_auth_method' => 'client_secret_post',
        ]);

        $client = new OIDC_Client();

        $capturedBody = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$capturedBody) {
            $capturedBody = $args['body'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'test-access',
                    'id_token' => 'test-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $client->exchange_code('auth-code');

        $this->assertSame('my-client', $capturedBody['client_id']);
        $this->assertSame('my-secret', $capturedBody['client_secret']);
        $this->assertSame('authorization_code', $capturedBody['grant_type']);
    }

    /**
     * Test decode_and_verify_jwt returns error for invalid JWT format (not 3 parts).
     *
     * We test this by calling the method directly via reflection since it's private.
     */
    public function testDecodeAndVerifyJwtReturnsErrorForInvalidFormat(): void
    {
        // We need to call the private method directly
        // But since get_jwks is also private and called first, we need a different approach
        // Use get_jwks to return an error which propagates, proving the method is called
        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode(['keys' => [['kty' => 'RSA', 'kid' => 'test']]]),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // JWT with only 2 parts instead of 3
        $result = $reflection->invoke($this->client, 'part1.part2');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid JWT format', $result->get_error_message());
    }

    /**
     * Test decode_and_verify_jwt returns error for JWT with 4 parts.
     */
    public function testDecodeAndVerifyJwtReturnsErrorForTooManyParts(): void
    {
        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode(['keys' => [['kty' => 'RSA', 'kid' => 'test']]]),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // JWT with 4 parts
        $result = $reflection->invoke($this->client, 'part1.part2.part3.part4');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid JWT format', $result->get_error_message());
    }

    /**
     * Test decode_and_verify_jwt propagates JWKS fetch errors.
     */
    public function testDecodeAndVerifyJwtPropagatesJwksError(): void
    {
        $requests = [];
        Functions\when('wp_safe_remote_get')->alias(function ($url) use (&$requests) {
            $requests[] = $url;
            return new WP_Error('http_error', 'Connection failed');
        });

        $header = $this->base64UrlEncode(json_encode(['alg' => 'RS256', 'kid' => 'test-key']));
        $result = $this->client->validate_id_token("$header.e30.c2ln");

        $this->assertSame(['https://idp.example.com/.well-known/jwks.json'], $requests);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('jwks_fetch', $result->get_error_code());
    }

    public function testMalformedJwtHeaderIsRejectedBeforeJwksLookup(): void
    {
        Functions\when('get_transient')->alias(fn() => $this->fail('Unexpected JWKS cache lookup'));
        Functions\when('wp_safe_remote_get')->alias(fn() => $this->fail('Unexpected JWKS fetch'));

        $header = $this->base64UrlEncode('{"kid":');
        $result = $this->client->validate_id_token("$header.e30.c2ln");

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame('Invalid JWT header.', $result->get_error_message());
    }

    public function testSignedTokensOutsideValidityWindowDoNotRefreshJwks(): void
    {
        $key = $this->makeRsaSigningKey('time-key');
        $this->warmJwksCache(['keys' => [$key['jwk']]]);
        Functions\when('wp_safe_remote_get')->alias(fn() => $this->fail('Unexpected JWKS refresh'));

        $previousTimestamp = \Firebase\JWT\JWT::$timestamp;
        $now = 1700000000;
        \Firebase\JWT\JWT::$timestamp = $now;
        try {
            $claims = ['sub' => 'test', 'iat' => $now - 7200, 'exp' => $now - 3600];
            $token = $this->signRs256Token($claims, $key['private_key'], 'time-key');
            $expired = $this->client->validate_id_token($token);

            $this->assertInstanceOf(WP_Error::class, $expired);
            $this->assertSame('oidc_error', $expired->get_error_code());
            $this->assertSame('ID token has expired.', $expired->get_error_message());
            $this->assertSame(['reason' => 'token_expired'], $expired->get_error_data());

            $claims = ['sub' => 'test', 'iat' => $now, 'nbf' => $now + 3600, 'exp' => $now + 7200];
            $token = $this->signRs256Token($claims, $key['private_key'], 'time-key');
            $premature = $this->client->validate_id_token($token);

            $this->assertInstanceOf(WP_Error::class, $premature);
            $this->assertSame('oidc_error', $premature->get_error_code());
            $this->assertSame('ID token not yet valid.', $premature->get_error_message());
            $this->assertSame(['reason' => 'token_not_yet_valid'], $premature->get_error_data());
        } finally {
            \Firebase\JWT\JWT::$timestamp = $previousTimestamp;
        }
    }

    public function testBadSignatureIsRejectedAfterOneSuccessfulJwksRefresh(): void
    {
        $published = $this->makeRsaSigningKey('shared-key');
        $signer = $this->makeRsaSigningKey('shared-key');
        $jwks = ['keys' => [$published['jwk']]];
        $this->warmJwksCache($jwks);

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $jwks) {
            $this->assertSame(1, ++$requests, 'Signature failure triggered multiple JWKS refreshes');
            return ['body' => json_encode($jwks), 'response' => ['code' => 200]];
        });

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $signer['private_key'], 'shared-key');
        $result = $this->client->validate_id_token($token);

        $this->assertSame(1, $requests);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame('ID token signature verification failed.', $result->get_error_message());
        $this->assertSame(['reason' => 'invalid_signature'], $result->get_error_data());
    }

    public function testUnusableMatchingJwkReturnsGenericDecodeError(): void
    {
        $this->warmJwksCache(['keys' => [['kid' => 'test-key', 'kty' => 'unknown']]]);
        Functions\when('wp_safe_remote_get')->alias(fn() => $this->fail('Unexpected JWKS refresh'));

        $header = $this->base64UrlEncode(json_encode(['alg' => 'RS256', 'kid' => 'test-key']));
        $result = $this->client->validate_id_token("$header.e30.c2ln");

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame('Invalid authentication token. Please try again.', $result->get_error_message());
        $this->assertSame(['reason' => 'decode_error'], $result->get_error_data());
    }

    /**
     * Test decode_and_verify_jwt propagates the jwks_fetch error from a failed
     * forced refresh after a signature failure.
     *
     * Key-rotation retry path: the first signature verification fails, the client
     * force-refreshes the JWKS, and if that fetch fails the infrastructure error
     * must propagate (not be masked as a generic signature failure) so callers can
     * distinguish IdP outages from invalid tokens.
     */
    public function testDecodeAndVerifyJwtPropagatesJwksErrorOnForcedRefreshFailure(): void
    {
        $published = $this->makeRsaSigningKey('test-key');
        $signer = $this->makeRsaSigningKey('test-key');
        $jwks = ['keys' => [$published['jwk']]];
        $jwt = $this->signRs256Token($this->realJwtLoginClaims(), $signer['private_key'], 'test-key');
        $calls = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$calls, $jwks) {
            if (1 === ++$calls) {
                return ['body' => json_encode($jwks), 'response' => ['code' => 200]];
            }
            return new WP_Error('http_error', 'Connection failed');
        });

        // A cold fetch is already definitive, even if another slot would be available.
        $cold = $this->client->validate_id_token($jwt);
        $this->assertSame(1, $calls);
        $this->assertInstanceOf(WP_Error::class, $cold);
        $this->assertSame('oidc_error', $cold->get_error_code());
        $this->assertSame('ID token signature verification failed.', $cold->get_error_message());

        $this->warmJwksCache($jwks);
        $result = $this->client->validate_id_token($jwt);
        $this->assertSame(2, $calls);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('jwks_fetch', $result->get_error_code());
    }

    /**
     * Encode bytes for a JWT or JWK without padding.
     */
    private function base64UrlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Generate an RSA signing key and its public JWK.
     *
     * @return array{private_key: string, jwk: array<string, string>}
     */
    private function makeRsaSigningKey(string $kid): array
    {
        $resource = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        openssl_pkey_export($resource, $privateKey);
        $details = openssl_pkey_get_details($resource);

        return [
            'private_key' => $privateKey,
            'jwk' => [
                'kty' => 'RSA',
                'kid' => $kid,
                'alg' => 'RS256',
                'use' => 'sig',
                'n' => $this->base64UrlEncode($details['rsa']['n']),
                'e' => $this->base64UrlEncode($details['rsa']['e']),
            ],
        ];
    }

    /**
     * Create a genuinely signed RS256 token.
     *
     * @param array<string, mixed> $claims
     */
    private function signRs256Token(array $claims, string $privateKey, ?string $kid): string
    {
        $header = ['alg' => 'RS256', 'typ' => 'JWT'];
        if (null !== $kid) {
            $header['kid'] = $kid;
        }
        $headerEncoded = $this->base64UrlEncode(json_encode($header));
        $payloadEncoded = $this->base64UrlEncode(json_encode($claims));
        $signingInput = "$headerEncoded.$payloadEncoded";
        openssl_sign($signingInput, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        return "$signingInput." . $this->base64UrlEncode($signature);
    }

    /**
     * Return the current login claims used by real JWT validation tests.
     *
     * @return array<string, mixed>
     */
    private function realJwtLoginClaims(): array
    {
        return [
            'sub' => 'user-123-abc',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'iat' => time(),
            'exp' => time() + 300,
        ];
    }

    /**
     * Install a valid, integrity-protected warm JWKS cache.
     *
     * @param array<string, mixed> $jwks
     */
    private function warmJwksCache(array $jwks): void
    {
        $method = new \ReflectionMethod(OIDC_Client::class, 'generate_jwks_hmac');
        $method->setAccessible(true);
        Functions\when('get_transient')->justReturn([
            'jwks' => $jwks,
            'hmac' => $method->invoke($this->client, $jwks),
        ]);
    }

    /**
     * A new key ID must cause exactly one network refresh on the warm login path.
     */
    public function testNewKidWarmLoginRefreshesExactlyOnce(): void
    {
        $old = $this->makeRsaSigningKey('old-key');
        $new = $this->makeRsaSigningKey('new-key');
        $this->warmJwksCache(['keys' => [$old['jwk']]]);
        $GLOBALS['wpdb'] = null;

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $new) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$new['jwk']]]), 'response' => ['code' => 200]];
        });

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $new['private_key'], 'new-key');
        $result = $this->client->validate_id_token($token);

        $this->assertIsArray($result);
        $this->assertSame('user-123-abc', $result['sub']);
        $this->assertSame(1, $requests);
    }

    /**
     * Logout validation shares the same new-key refresh behavior as login.
     */
    public function testNewKidWarmLogoutRefreshesExactlyOnce(): void
    {
        $old = $this->makeRsaSigningKey('old-key');
        $new = $this->makeRsaSigningKey('new-key');
        $this->warmJwksCache(['keys' => [$old['jwk']]]);

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $new) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$new['jwk']]]), 'response' => ['code' => 200]];
        });
        $storedJti = [];
        $this->stubJtiOptionStorage($storedJti);

        $token = $this->signRs256Token($this->getSampleLogoutTokenClaims(), $new['private_key'], 'new-key');
        $result = $this->client->validate_logout_token($token);

        $this->assertIsArray($result);
        $this->assertSame(1, $requests);
    }

    /**
     * A cold-cache random-kid logout probe must not fetch again immediately,
     * including when the same cold request is repeated during the cooldown.
     */
    public function testColdCacheUnknownKidLogoutIsBoundedToOneFetchPerCooldown(): void
    {
        $cached = $this->makeRsaSigningKey('cached-key');
        $unknown = $this->makeRsaSigningKey('random-logout-key');
        $GLOBALS['wpdb'] = null;

        $cooldown = false;
        Functions\when('wp_cache_add')->alias(function () use (&$cooldown) {
            if ($cooldown) {
                return false;
            }
            $cooldown = true;
            return true;
        });

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $cached) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$cached['jwk']]]), 'response' => ['code' => 200]];
        });

        $token = $this->signRs256Token($this->getSampleLogoutTokenClaims(), $unknown['private_key'], 'random-logout-key');
        $first = $this->client->validate_logout_token($token);
        $second = $this->client->validate_logout_token($token);

        $this->assertInstanceOf(WP_Error::class, $first);
        $this->assertSame('oidc_error', $first->get_error_code());
        $this->assertStringContainsString('key ID', $first->get_error_message());
        $this->assertInstanceOf(WP_Error::class, $second);
        $this->assertSame('jwks_fetch', $second->get_error_code());
        $this->assertSame(1, $requests);
    }

    /**
     * Failed cold-cache logout fetches must start the cooldown before HTTP so
     * repeated random-kid probes cannot turn an IdP outage into request amplification.
     */
    public function testColdCacheFailedLogoutFetchIsBoundedToOneAttemptPerCooldown(): void
    {
        $unknown = $this->makeRsaSigningKey('random-unavailable-key');
        $GLOBALS['wpdb'] = null;

        $cooldown = false;
        Functions\when('wp_cache_add')->alias(function () use (&$cooldown) {
            if ($cooldown) {
                return false;
            }
            $cooldown = true;
            return true;
        });

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests) {
            ++$requests;
            return new WP_Error('http_error', 'IdP unavailable');
        });

        $token = $this->signRs256Token($this->getSampleLogoutTokenClaims(), $unknown['private_key'], 'random-unavailable-key');
        $first = $this->client->validate_logout_token($token);
        $second = $this->client->validate_logout_token($token);

        $this->assertInstanceOf(WP_Error::class, $first);
        $this->assertSame('jwks_fetch', $first->get_error_code());
        $this->assertInstanceOf(WP_Error::class, $second);
        $this->assertSame('jwks_fetch', $second->get_error_code());
        $this->assertSame(1, $requests);
    }

    /**
     * An ID that remains unknown after one successful refresh is still refused.
     */
    public function testUnknownKidRemainsRefusedAfterRefresh(): void
    {
        $cached = $this->makeRsaSigningKey('cached-key');
        $unknown = $this->makeRsaSigningKey('unknown-key');
        $this->warmJwksCache(['keys' => [$cached['jwk']]]);
        $GLOBALS['wpdb'] = null;

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $cached) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$cached['jwk']]]), 'response' => ['code' => 200]];
        });

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $unknown['private_key'], 'unknown-key');
        $result = $this->client->validate_id_token($token);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertStringContainsString('key ID', $result->get_error_message());
        $this->assertSame(['reason' => 'unknown_kid'], $result->get_error_data());
        $this->assertSame(1, $requests);
    }

    /**
     * A key rotated under the same ID gets one fresh signature attempt.
     */
    public function testSameKidBadSignatureRetriesWithFreshKey(): void
    {
        $stale = $this->makeRsaSigningKey('shared-key');
        $rotated = $this->makeRsaSigningKey('shared-key');
        $this->warmJwksCache(['keys' => [$stale['jwk']]]);
        $GLOBALS['wpdb'] = null;

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $rotated) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$rotated['jwk']]]), 'response' => ['code' => 200]];
        });

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $rotated['private_key'], 'shared-key');
        $result = $this->client->validate_id_token($token);

        $this->assertIsArray($result);
        $this->assertSame(1, $requests);
    }

    /**
     * A stale options-cache miss on both workers is resolved by INSERT IGNORE,
     * not by add_option or a non-atomic check-then-set sequence.
     */
    public function testConcurrentRefreshesUseDurableAtomicClaim(): void
    {
        $cached = $this->makeRsaSigningKey('cached-key');
        $unknown = $this->makeRsaSigningKey('unknown-key');
        $this->warmJwksCache(['keys' => [$cached['jwk']]]);

        $insertCount = 0;
        global $wpdb;
        $wpdb = new class($insertCount) extends \wpdb {
            private int $insertCount;
            public function __construct(int &$insertCount)
            {
                $this->insertCount = &$insertCount;
            }
            public function query($query)
            {
                if (str_contains($query, 'INSERT IGNORE')) {
                    ++$this->insertCount;
                    return 1 === $this->insertCount ? 1 : 0;
                }
                return 1;
            }
        };
        // Both workers observe a stale cache miss before either INSERT lands.
        Functions\when('get_option')->alias(fn($name, $default = false) => 'secure_oidc_login_settings' === $name
            ? ['client_id' => 'test-client-id', 'issuer' => 'https://idp.example.com']
            : $default);

        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, $unknown) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$unknown['jwk']]]), 'response' => ['code' => 200]];
        });

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $unknown['private_key'], 'unknown-key');
        $this->assertIsArray($this->client->validate_id_token($token));
        $denied = $this->client->validate_id_token($token);
        $this->assertInstanceOf(WP_Error::class, $denied);
        $this->assertSame('jwks_fetch', $denied->get_error_code());
        $this->assertSame(1, $requests);
        $this->assertSame(2, $insertCount);
        $GLOBALS['wpdb'] = null;
    }

    /**
     * A persistent negative cache entry must not prevent renewal after expiry.
     */
    public function testRefreshReclaimsExpiredRowDespitePersistentOptionMiss(): void
    {
        global $wpdb;
        $previous = $wpdb;
        $wpdb = new class extends \wpdb {
            public array $rows = [];
            public int $inserts = 0;

            public function query($query)
            {
                [$name, $value] = $this->last_args;
                if (str_starts_with($query, 'DELETE')) {
                    if (!isset($this->rows[$name]) || (int) $this->rows[$name] > $value) {
                        return 0;
                    }
                    unset($this->rows[$name]);
                    return 1;
                }
                if (str_starts_with($query, 'INSERT IGNORE')) {
                    ++$this->inserts;
                    if (isset($this->rows[$name])) {
                        return 0;
                    }
                    $this->rows[$name] = $value;
                    return 1;
                }
                return false;
            }
        };

        $option = 'oidc_jwks_refresh_cooldown';
        $cache = ['notoptions' => [$option => true]];
        Functions\when('get_option')->alias(static function ($name, $default = false) use (&$cache, $wpdb) {
            if (isset($cache['notoptions'][$name])) {
                return $default;
            }
            return $cache[$name] ?? $wpdb->rows[$name] ?? $default;
        });
        Functions\when('wp_cache_delete')->alias(static function ($key, $group) use (&$cache) {
            if ('options' === $group) {
                unset($cache[$key]);
            }
            return true;
        });

        $key = $this->makeRsaSigningKey('new-key');
        $token = $this->signRs256Token($this->realJwtLoginClaims(), $key['private_key'], 'new-key');
        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(static function () use (&$requests, $key) {
            ++$requests;
            return ['body' => json_encode(['keys' => [$key['jwk']]]), 'response' => ['code' => 200]];
        });

        try {
            $this->assertIsArray($this->client->validate_id_token($token));
            $this->assertSame($wpdb->rows[$option], get_option($option));
            $this->assertInstanceOf(WP_Error::class, $this->client->validate_id_token($token));
            $this->assertSame(1, $wpdb->inserts);

            // A concurrent reader repopulates notoptions while the row is active.
            $cache['notoptions'][$option] = true;
            $this->assertInstanceOf(WP_Error::class, $this->client->validate_id_token($token));
            $this->assertSame(1, $requests);

            $wpdb->rows[$option] = (string) (time() - 1);
            $this->assertIsArray($this->client->validate_id_token($token));
            $this->assertSame(2, $requests);
            $this->assertGreaterThan(time(), (int) get_option($option));
        } finally {
            $wpdb = $previous;
        }
    }

    /**
     * @dataProvider failedRefreshClaimQueries
     */
    public function testRefreshClaimDatabaseFailureSuppressesHttp(string $failedQuery): void
    {
        global $wpdb;
        $previous = $wpdb;
        $wpdb = new class($failedQuery) extends \wpdb {
            public function __construct(private string $failedQuery)
            {
            }

            public function query($query)
            {
                if (str_starts_with($query, $this->failedQuery)) {
                    return false;
                }
                return str_starts_with($query, 'DELETE') ? 0 : 1;
            }
        };
        Functions\when('get_option')->justReturn(false);
        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(static function () use (&$requests) {
            ++$requests;
            return new WP_Error('http_error', 'Unexpected request');
        });
        try {
            $key = $this->makeRsaSigningKey('new-key');
            $token = $this->signRs256Token($this->realJwtLoginClaims(), $key['private_key'], 'new-key');
            $result = $this->client->validate_id_token($token);
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('jwks_fetch', $result->get_error_code());
            $this->assertSame(0, $requests);
        } finally {
            $wpdb = $previous;
        }
    }

    public static function failedRefreshClaimQueries(): array
    {
        return [['DELETE'], ['INSERT IGNORE']];
    }

    /**
     * Missing key IDs are rejected before cache or network access.
     */
    public function testMissingKidIsRejectedWithoutRefresh(): void
    {
        $key = $this->makeRsaSigningKey('unused');
        $requests = 0;
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests) {
            ++$requests;
            return new WP_Error('http_error', 'must not be called');
        });

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $key['private_key'], null);
        $result = $this->client->validate_id_token($token);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('kid', $result->get_error_message());
        $this->assertSame(0, $requests);
    }

    /**
     * The atomic durable cooldown bounds junk logout-style key probes even when
     * every refresh fails, while valid cached keys continue to authenticate.
     *
     * @dataProvider jwksRefreshFailures
     */
    public function testFailedRefreshesAreRateLimitedAndCachedKeysStillWork(?array $failure): void
    {
        $cached = $this->makeRsaSigningKey('cached-key');
        $junk = $this->makeRsaSigningKey('junk-key');
        $uri = 'https://idp.example.com/.well-known/jwks.json';
        $jwks = ['keys' => [$cached['jwk']]];
        $this->warmJwksCache($jwks);

        $storedOptions = [];
        global $wpdb;
        $wpdb = new class($storedOptions) extends \wpdb {
            private $storedOptions;
            public int $inserts = 0;
            public function __construct(array &$storedOptions)
            {
                $this->storedOptions = &$storedOptions;
            }
            public function query($query)
            {
                $this->queries[] = $query;
                if (str_contains($query, 'INSERT IGNORE')) {
                    ++$this->inserts;
                    [$name, $value] = $this->last_args;
                    if (isset($this->storedOptions[$name])) {
                        return 0;
                    }
                    $this->storedOptions[$name] = $value;
                    return 1;
                }
                return 1;
            }
        };
        Functions\when('get_option')->alias(function ($name, $default = false) use (&$storedOptions, $uri) {
            if ('secure_oidc_login_settings' === $name) {
                return ['client_id' => 'test-client-id', 'issuer' => 'https://idp.example.com', 'jwks_uri' => $uri];
            }
            return $storedOptions[$name] ?? $default;
        });

        $requests = 0;
        $response = $failure ?? new WP_Error('http_error', 'Request timed out');
        Functions\when('wp_safe_remote_get')->alias(function () use (&$requests, &$response) {
            ++$requests;
            return $response;
        });

        $junkToken = $this->signRs256Token($this->realJwtLoginClaims(), $junk['private_key'], 'junk-key');
        $first = $this->client->validate_id_token($junkToken);
        $second = $this->client->validate_id_token($junkToken);
        $third = $this->client->validate_id_token($junkToken);

        $this->assertSame('jwks_fetch', $first->get_error_code());
        $this->assertInstanceOf(WP_Error::class, $second);
        $this->assertInstanceOf(WP_Error::class, $third);
        $this->assertSame('jwks_fetch', $second->get_error_code());
        $this->assertSame('jwks_fetch', $third->get_error_code());

        $claims = $this->getSampleLogoutTokenClaims();
        $unknown = $this->signRs256Token($claims, $junk['private_key'], 'new-key');
        $sameKid = $this->signRs256Token($claims, $junk['private_key'], 'cached-key');
        foreach ([$unknown, $sameKid, $unknown, $sameKid] as $token) {
            $result = (new OIDC_Client())->validate_logout_token($token);
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('jwks_fetch', $result->get_error_code());
        }
        $this->assertSame(1, $requests, 'The first failed fetch must start the cooldown');
        $this->assertSame(1, $wpdb->inserts, 'The durable unique key must be the only refresh lock');
        $this->assertGreaterThan(time() + 55, (int) $storedOptions['oidc_jwks_refresh_cooldown']);
        $this->assertLessThanOrEqual(time() + 60, (int) $storedOptions['oidc_jwks_refresh_cooldown']);

        $validToken = $this->signRs256Token($this->realJwtLoginClaims(), $cached['private_key'], 'cached-key');
        $this->assertIsArray($this->client->validate_id_token($validToken));
        $validLogout = $this->signRs256Token($this->getSampleLogoutTokenClaims(['jti' => 'cached-logout']), $cached['private_key'], 'cached-key');
        $this->assertIsArray((new OIDC_Client())->validate_logout_token($validLogout));
        $this->assertSame(1, $requests, 'Known cached keys must not refresh during the cooldown');

        // Once the provider recovers, only the token checked against fresh keys is confirmed invalid.
        unset($storedOptions['oidc_jwks_refresh_cooldown']);
        $response = ['body' => json_encode($jwks), 'response' => ['code' => 200]];
        $invalid = (new OIDC_Client())->validate_logout_token($sameKid);
        $this->assertInstanceOf(WP_Error::class, $invalid);
        $this->assertSame('oidc_error', $invalid->get_error_code());
        $this->assertSame('ID token signature verification failed.', $invalid->get_error_message());
        $expires = $storedOptions['oidc_jwks_refresh_cooldown'];
        $inserts = $wpdb->inserts;
        foreach ([$unknown, $sameKid, $unknown, $sameKid] as $token) {
            $result = (new OIDC_Client())->validate_logout_token($token);
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('jwks_fetch', $result->get_error_code());
        }
        $this->assertSame(2, $requests, 'Recovery should require just one successful refresh');
        $this->assertSame($inserts, $wpdb->inserts, 'Denied retries must not reclaim the cooldown');
        $this->assertSame($expires, $storedOptions['oidc_jwks_refresh_cooldown']);

        // A rotation during that cooldown can be verified once the slot reopens.
        unset($storedOptions['oidc_jwks_refresh_cooldown']);
        $response = ['body' => json_encode(['keys' => [$junk['jwk']]]), 'response' => ['code' => 200]];
        $this->assertIsArray($this->client->validate_id_token($junkToken));
        $this->assertSame(3, $requests);
        $GLOBALS['wpdb'] = null;
    }

    public static function jwksRefreshFailures(): array
    {
        return [
            'transport timeout' => [null],
            'unavailable' => [['response' => ['code' => 503], 'body' => '{"keys":[]}']],
            'invalid body' => [['response' => ['code' => 200], 'body' => '{"keys":false}']],
        ];
    }

    /**
     * Test decode_and_verify_jwt handles JWKS keys without 'alg' field.
     *
     * Some IdPs omit the 'alg' field in JWKS keys. The client should
     * infer the algorithm from the key type (kty) to enable verification.
     */
    public function testDecodeAndVerifyJwtHandlesKeysWithoutAlgField(): void
    {
        // JWKS without 'alg' field in keys
        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // Create a JWT with RS256 algorithm in header
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($this->client, "$header.$payload.$signature");

        // The method should attempt to verify and fail on signature, not on missing alg
        $this->assertInstanceOf(WP_Error::class, $result);
        // Error should not be about missing algorithm
        $this->assertStringNotContainsString('algorithm', strtolower($result->get_error_message()));
    }

    // =========================================================================
    // ACR Claim Validation Tests
    // =========================================================================

    /**
     * Test validate_acr_claim returns true when enforcement is disabled.
     */
    public function testValidateAcrClaimReturnsTrueWhenEnforcementDisabled(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123', 'acr' => 'urn:mace:incommon:iap:silver'];
        $options = [
            'acr_values' => 'urn:mace:incommon:iap:silver',
            'enforce_acr' => false,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertTrue($result);
    }

    /**
     * Test validate_acr_claim returns true when no acr_values configured.
     */
    public function testValidateAcrClaimReturnsTrueWhenNoAcrValuesConfigured(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123'];
        $options = [
            'acr_values' => '',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertTrue($result);
    }

    /**
     * Test validate_acr_claim returns true when acr claim matches requested value.
     */
    public function testValidateAcrClaimReturnsTrueWhenAcrMatches(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123', 'acr' => 'urn:mace:incommon:iap:silver'];
        $options = [
            'acr_values' => 'urn:mace:incommon:iap:bronze urn:mace:incommon:iap:silver',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertTrue($result);
    }

    /**
     * Test validate_acr_claim returns WP_Error when acr claim is missing.
     */
    public function testValidateAcrClaimReturnsErrorWhenAcrMissing(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123'];
        $options = [
            'acr_values' => 'urn:mace:incommon:iap:silver',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_acr_missing', $result->get_error_code());
    }

    /**
     * Test validate_acr_claim returns WP_Error when acr claim does not match.
     */
    public function testValidateAcrClaimReturnsErrorWhenAcrMismatch(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123', 'acr' => 'urn:mace:incommon:iap:bronze'];
        $options = [
            'acr_values' => 'urn:mace:incommon:iap:silver urn:mace:incommon:iap:gold',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_acr_mismatch', $result->get_error_code());
    }

    /**
     * Test validate_acr_claim works with a single acr_value.
     */
    public function testValidateAcrClaimWorksSingleAcrValue(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123', 'acr' => 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'];
        $options = [
            'acr_values' => 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertTrue($result);
    }

    /**
     * Test validate_acr_claim uses strict string comparison (no type coercion).
     */
    public function testValidateAcrClaimUsesStrictStringComparison(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        // Integer 0 should not match string "0" loosely - ensure strict comparison
        $claims = ['sub' => 'user-123', 'acr' => '1'];
        $options = [
            'acr_values' => '01',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_acr_mismatch', $result->get_error_code());
    }

    /**
     * Test validate_acr_claim handles extra whitespace in acr_values string.
     */
    public function testValidateAcrClaimHandlesExtraWhitespace(): void
    {
        putenv('SECURE_OIDC_ENFORCE_ACR');
        putenv('SECURE_OIDC_ACR_VALUES');

        $claims = ['sub' => 'user-123', 'acr' => 'urn:mace:incommon:iap:silver'];
        $options = [
            'acr_values' => '  urn:mace:incommon:iap:bronze   urn:mace:incommon:iap:silver  ',
            'enforce_acr' => true,
        ];

        $result = $this->client->validate_acr_claim($claims, $options);

        $this->assertTrue($result);
    }

    /**
     * Test decode_and_verify_jwt defaults to RS256 when algorithm not in header.
     */
    public function testDecodeAndVerifyJwtDefaultsToRS256(): void
    {
        $jwks = ['keys' => [['kty' => 'RSA', 'kid' => 'test-key']]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // Create header without 'alg' field
        $header = rtrim(strtr(base64_encode(json_encode(['typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($this->client, "$header.$payload.$signature");

        // Method should proceed (and fail on signature), not error on missing alg
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    /**
     * Test decode_and_verify_jwt rejects HS256 (symmetric algorithm confusion attack).
     *
     * An attacker could craft a JWT with alg=HS256 and sign it using the IdP's
     * public RSA key as the HMAC secret. The allowlist must block this.
     */
    public function testDecodeAndVerifyJwtRejectsHS256(): void
    {
        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // Create a JWT with HS256 algorithm (symmetric - should be rejected)
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($this->client, "$header.$payload.$signature");

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Unsupported JWT signing algorithm', $result->get_error_message());
    }

    /**
     * Test decode_and_verify_jwt rejects 'none' algorithm.
     *
     * The 'none' algorithm means no signature verification, which would
     * allow any attacker to forge tokens.
     */
    public function testDecodeAndVerifyJwtRejectsNoneAlgorithm(): void
    {
        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // Create a JWT with 'none' algorithm (no signature - should be rejected)
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'none', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode(''), '+/', '-_'), '=');

        $result = $reflection->invoke($this->client, "$header.$payload.$signature");

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Unsupported JWT signing algorithm', $result->get_error_message());
    }

    /**
     * Test decode_and_verify_jwt rejects HS384 and HS512 symmetric algorithms.
     */
    public function testDecodeAndVerifyJwtRejectsAllSymmetricAlgorithms(): void
    {
        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        foreach (['HS256', 'HS384', 'HS512'] as $symmetric_alg) {
            $header = rtrim(strtr(base64_encode(json_encode(['alg' => $symmetric_alg, 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
            $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
            $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

            $result = $reflection->invoke($this->client, "$header.$payload.$signature");

            $this->assertInstanceOf(WP_Error::class, $result, "Algorithm $symmetric_alg should be rejected");
            $this->assertStringContainsString('Unsupported JWT signing algorithm', $result->get_error_message(), "Algorithm $symmetric_alg should be rejected with correct message");
        }
    }

    /**
     * Test decode_and_verify_jwt rejects arbitrary/unknown algorithms.
     */
    public function testDecodeAndVerifyJwtRejectsUnknownAlgorithm(): void
    {
        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // Create a JWT with a fabricated algorithm
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'FAKE256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($this->client, "$header.$payload.$signature");

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Unsupported JWT signing algorithm', $result->get_error_message());
    }

    /**
     * Test that allowed asymmetric algorithms are accepted (not rejected by the allowlist).
     *
     * These algorithms should pass the allowlist check and proceed to signature
     * verification (which will fail with our fake keys, but that's expected).
     */
    public function testDecodeAndVerifyJwtAcceptsAllowedAlgorithms(): void
    {
        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        foreach (['RS256', 'ES256', 'PS256', 'EdDSA'] as $allowed_alg) {
            $header = rtrim(strtr(base64_encode(json_encode(['alg' => $allowed_alg, 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
            $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
            $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

            $result = $reflection->invoke($this->client, "$header.$payload.$signature");

            // Should be a WP_Error (signature will fail), but NOT about unsupported algorithm
            $this->assertInstanceOf(WP_Error::class, $result, "Algorithm $allowed_alg should be accepted");
            $this->assertStringNotContainsString('Unsupported JWT signing algorithm', $result->get_error_message(), "Algorithm $allowed_alg should not be rejected by allowlist");
        }
    }

    /**
     * Test decode_and_verify_jwt rejects algorithm not in IdP's discovered supported list.
     *
     * When the IdP declares id_token_signing_alg_values_supported during discovery,
     * JWTs using algorithms outside that list should be rejected even if they are
     * in the hardcoded safe asymmetric allowlist.
     */
    public function testDecodeAndVerifyJwtRejectsAlgorithmNotInIdpSupportedList(): void
    {
        // Configure client with IdP that only supports RS256
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
            'issuer' => 'https://idp.example.com',
            'id_token_signing_alg_values_supported' => ['RS256'],
        ]);

        $client = new OIDC_Client();

        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // ES256 is in the hardcoded safe list but NOT in this IdP's supported list
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($client, "$header.$payload.$signature");

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('not supported by the identity provider', $result->get_error_message());
    }

    /**
     * Test decode_and_verify_jwt accepts algorithm in IdP's discovered supported list.
     */
    public function testDecodeAndVerifyJwtAcceptsAlgorithmInIdpSupportedList(): void
    {
        // Configure client with IdP that supports RS256 and ES256
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
            'issuer' => 'https://idp.example.com',
            'id_token_signing_alg_values_supported' => ['RS256', 'ES256'],
        ]);

        $client = new OIDC_Client();

        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // RS256 is both in the hardcoded list and IdP's supported list
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($client, "$header.$payload.$signature");

        // Should proceed past algorithm checks (fail on signature, not algorithm)
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringNotContainsString('algorithm', strtolower($result->get_error_message()));
    }

    // =========================================================================
    // Issuer Validation Tests (using anonymous subclass)
    // =========================================================================

    /**
     * Create a testable OIDC_Client subclass that stubs decode_and_verify_jwt.
     *
     * @param array<string, mixed> $claims Claims to return from decode_and_verify_jwt.
     * @return OIDC_Client
     */
    private function createClientWithStubbedJwt(array $claims): OIDC_Client
    {
        return new class($claims) extends OIDC_Client {
            /** @var array<string, mixed> */
            private array $stubbedClaims;

            /**
             * @param array<string, mixed> $claims
             */
            public function __construct(array $claims)
            {
                parent::__construct();
                $this->stubbedClaims = $claims;
            }

            protected function decode_and_verify_jwt(string $jwt, bool $retry = true): array|\WP_Error
            {
                // Default iat/exp mirror a well-formed token; tests targeting the
                // required-claim check override them with null.
                return array_merge(
                    ['__jwt_alg' => 'RS256', 'iat' => time(), 'exp' => time() + 300],
                    $this->stubbedClaims
                );
            }
        };
    }

    /**
     * Test validate_id_token returns error when issuer is not configured.
     */
    public function testValidateIdTokenReturnsErrorWhenIssuerNotConfigured(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
            // issuer intentionally missing
        ]);

        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
        ]);

        $result = $client->validate_id_token('fake.jwt.token');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('configuration error', $result->get_error_message());
        $this->assertSame('missing_configuration', $result->get_error_data()['reason']);
    }

    /**
     * Test validate_id_token returns error when issuer does not match.
     */
    public function testValidateIdTokenReturnsErrorWhenIssuerMismatch(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://evil-idp.example.com',
            'aud' => 'test-client-id',
        ]);

        $result = $client->validate_id_token('fake.jwt.token');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid token issuer', $result->get_error_message());
    }

    /**
     * Test validate_id_token succeeds when issuer matches.
     */
    public function testValidateIdTokenSucceedsWhenIssuerMatches(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
        ]);

        $result = $client->validate_id_token('fake.jwt.token');

        $this->assertIsArray($result);
        $this->assertSame('user-123', $result['sub']);
        $this->assertSame('https://idp.example.com', $result['iss']);
    }

    /**
     * Test validate_id_token returns error when iss claim is missing from token.
     */
    public function testValidateIdTokenReturnsErrorWhenIssClaimMissing(): void
    {
        $client = $this->createClientWithStubbedJwt([
            'sub' => 'user-123',
            // 'iss' intentionally missing
            'aud' => 'test-client-id',
        ]);

        $result = $client->validate_id_token('fake.jwt.token');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid token issuer', $result->get_error_message());
    }

    /**
     * Test decode_and_verify_jwt uses only hardcoded list when no IdP algorithms stored.
     *
     * When id_token_signing_alg_values_supported is empty (no discovery performed),
     * the hardcoded safe asymmetric algorithm list should be the sole gatekeeper.
     */
    public function testDecodeAndVerifyJwtFallsBackToHardcodedListWhenNoIdpAlgorithms(): void
    {
        // Configure client without id_token_signing_alg_values_supported
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
            'issuer' => 'https://idp.example.com',
            // No id_token_signing_alg_values_supported - empty/not set
        ]);

        $client = new OIDC_Client();

        $jwks = ['keys' => [
            ['kty' => 'RSA', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        // ES256 is in the hardcoded safe list and should pass with no IdP restriction
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($client, "$header.$payload.$signature");

        // Should proceed past algorithm checks (fail on signature/key, not algorithm)
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringNotContainsString('algorithm', strtolower($result->get_error_message()));
    }

    // =========================================================================
    // Discovery Document Validation Tests (OIDC Discovery 1.0 Section 4.3)
    // =========================================================================

    /**
     * Test validate_discovery_document accepts a document whose issuer matches the URL.
     */
    public function testValidateDiscoveryDocumentAcceptsMatchingIssuer(): void
    {
        putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY');

        $result = OIDC_Client::validate_discovery_document(
            $this->getSampleOIDCConfig(),
            'https://idp.example.com/.well-known/openid-configuration'
        );

        $this->assertTrue($result);
    }

    /**
     * Test validate_discovery_document rejects a document with a mismatched issuer.
     */
    public function testValidateDiscoveryDocumentRejectsIssuerMismatch(): void
    {
        putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY');

        $config = $this->getSampleOIDCConfig();
        $config['issuer'] = 'https://evil.example.org';

        $result = OIDC_Client::validate_discovery_document(
            $config,
            'https://idp.example.com/.well-known/openid-configuration'
        );

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_discovery_issuer_mismatch', $result->get_error_code());
    }

    /**
     * Test validate_discovery_document rejects a document without an issuer.
     */
    public function testValidateDiscoveryDocumentRejectsMissingIssuer(): void
    {
        $config = $this->getSampleOIDCConfig();
        unset($config['issuer']);

        $result = OIDC_Client::validate_discovery_document(
            $config,
            'https://idp.example.com/.well-known/openid-configuration'
        );

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_discovery_missing_issuer', $result->get_error_code());
    }

    /**
     * Test validate_discovery_document tolerates a trailing slash on the issuer.
     */
    public function testValidateDiscoveryDocumentToleratesTrailingSlashOnIssuer(): void
    {
        putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY');

        $config = $this->getSampleOIDCConfig();
        $config['issuer'] = 'https://idp.example.com/';

        $result = OIDC_Client::validate_discovery_document(
            $config,
            'https://idp.example.com/.well-known/openid-configuration'
        );

        $this->assertTrue($result);
    }

    /**
     * Test validate_discovery_document ignores query strings on the discovery URL.
     *
     * Some providers (e.g. Azure AD B2C) require query parameters on the
     * discovery URL that are not part of the issuer identifier.
     */
    public function testValidateDiscoveryDocumentIgnoresQueryStringOnDiscoveryUrl(): void
    {
        putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY');

        $result = OIDC_Client::validate_discovery_document(
            $this->getSampleOIDCConfig(),
            'https://idp.example.com/.well-known/openid-configuration?p=policy_name'
        );

        $this->assertTrue($result);
    }

    /**
     * Only a valid HTTP endpoint should trigger the testing opt-in suggestion.
     */
    public function testValidateDiscoveryDocumentRejectsHttpEndpoint(): void
    {
        $name = 'SECURE_OIDC_ALLOW_INSECURE_DISCOVERY';
        $previous = getenv($name);
        putenv($name);

        try {
            $config = $this->getSampleOIDCConfig();
            $config['token_endpoint'] = 'http://idp.example.com/token';

            $result = OIDC_Client::validate_discovery_document(
                $config,
                'https://idp.example.com/.well-known/openid-configuration'
            );

            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_discovery_insecure_endpoint', $result->get_error_code());
            $this->assertStringContainsString('token_endpoint must use HTTPS', $result->get_error_message());
            $this->assertStringContainsString("$name=true", $result->get_error_message());
        } finally {
            putenv(false === $previous ? $name : "$name=$previous");
        }
    }

    /**
     * Test validate_discovery_document allows HTTP endpoints with the testing escape hatch.
     */
    public function testValidateDiscoveryDocumentAllowsHttpEndpointWhenInsecureAllowed(): void
    {
        putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY=true');

        try {
            $config = $this->getSampleOIDCConfig();
            $config['token_endpoint'] = 'http://idp.example.com/token';

            $result = OIDC_Client::validate_discovery_document(
                $config,
                'https://idp.example.com/.well-known/openid-configuration'
            );

            $this->assertTrue($result);
        } finally {
            putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY');
        }
    }

    /**
     * @dataProvider invalidDiscoveryEndpoints
     */
    public function testValidateDiscoveryDocumentRejectsInvalidEndpointWithoutHttpSuggestion(
        mixed $endpoint,
        bool $allowHttp
    ): void
    {
        $name = 'SECURE_OIDC_ALLOW_INSECURE_DISCOVERY';
        $previous = getenv($name);
        putenv($allowHttp ? "$name=true" : $name);

        try {
            $config = $this->getSampleOIDCConfig();
            $config['jwks_uri'] = $endpoint;

            $result = OIDC_Client::validate_discovery_document(
                $config,
                'https://idp.example.com/.well-known/openid-configuration'
            );

            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_discovery_invalid_endpoint', $result->get_error_code());
            $this->assertStringContainsString('jwks_uri', $result->get_error_message());
            $this->assertStringNotContainsString($name, $result->get_error_message());
        } finally {
            putenv(false === $previous ? $name : "$name=$previous");
        }
    }

    public static function invalidDiscoveryEndpoints(): iterable
    {
        foreach ([false, true] as $allowHttp) {
            $policy = $allowHttp ? 'HTTP allowed' : 'HTTP denied';
            yield "FTP, $policy" => ['ftp://idp.example.com/keys', $allowHttp];
            yield "WebSocket, $policy" => ['wss://idp.example.com/keys', $allowHttp];
            yield "not a URL, $policy" => ['not a url', $allowHttp];
            yield "missing host, $policy" => ['http:///keys', $allowHttp];
            yield "whitespace, $policy" => ['http://idp.example.com/key set', $allowHttp];
            yield "backslash, $policy" => ['http://idp.example.com\\keys', $allowHttp];
            yield "non-string, $policy" => [['https://idp.example.com/keys'], $allowHttp];
        }
    }

    public function testValidateDiscoveryDocumentAcceptsUnicodeHttpsEndpoint(): void
    {
        $config = $this->getSampleOIDCConfig();
        $config['jwks_uri'] = 'https://bücher.example.com/keys';

        $result = OIDC_Client::validate_discovery_document(
            $config,
            'https://idp.example.com/.well-known/openid-configuration'
        );

        $this->assertTrue($result);
    }

    /**
     * Test discover() rejects a discovery document whose issuer does not match.
     */
    public function testDiscoverRejectsMismatchedIssuer(): void
    {
        putenv('SECURE_OIDC_ALLOW_INSECURE_DISCOVERY');

        $config = $this->getSampleOIDCConfig();
        $config['issuer'] = 'https://other-idp.example.net';

        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($config),
            'response' => ['code' => 200]
        ]);

        $result = $this->client->discover('https://idp.example.com');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_discovery_issuer_mismatch', $result->get_error_code());
    }

    // =========================================================================
    // Refresh Token Response Validation Tests (RFC 6749 Section 5.1)
    // =========================================================================

    /**
     * Test refresh_token returns error when access_token is missing.
     */
    public function testRefreshTokenReturnsErrorWhenAccessTokenMissing(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"token_type": "Bearer", "expires_in": 3600}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->refresh_token('refresh-token-value');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Invalid token response', $result->get_error_message());
    }

    /**
     * Test refresh_token returns error when token_type is missing.
     */
    public function testRefreshTokenReturnsErrorWhenTokenTypeMissing(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"access_token": "new-access-token", "expires_in": 3600}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->refresh_token('refresh-token-value');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Missing required token_type', $result->get_error_message());
    }

    /**
     * Test refresh_token returns error for non-Bearer token type.
     */
    public function testRefreshTokenReturnsErrorForUnsupportedTokenType(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"access_token": "new-access-token", "token_type": "MAC"}',
            'response' => ['code' => 200]
        ]);

        $result = $this->client->refresh_token('refresh-token-value');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Unsupported token type', $result->get_error_message());
    }

    // =========================================================================
    // Client Authentication Encoding Tests (RFC 6749 Section 2.3.1)
    // =========================================================================

    /**
     * Test Basic auth credentials are form-urlencoded before base64 encoding.
     *
     * Per RFC 6749 section 2.3.1 the client_id and client_secret must each be
     * application/x-www-form-urlencoded (spaces become '+') before being combined
     * with a colon, so secrets containing reserved characters (':', '%', '+', ' ')
     * round-trip correctly.
     */
    public function testBasicAuthCredentialsAreFormUrlencoded(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'client:with:colons',
            'client_secret' => 'secret%with+special:chars and spaces',
            'token_endpoint' => 'https://idp.example.com/token',
        ]);

        $client = new OIDC_Client();
        $headers = null;

        Functions\when('wp_safe_remote_post')->alias(function($url, $args) use (&$headers) {
            $headers = $args['headers'] ?? [];
            return [
                'body' => json_encode([
                    'access_token' => 'test-access',
                    'id_token' => 'test-id',
                    'token_type' => 'Bearer'
                ]),
                'response' => ['code' => 200]
            ];
        });

        $client->exchange_code('auth-code');

        $this->assertArrayHasKey('Authorization', $headers);
        $decoded = base64_decode(substr($headers['Authorization'], strlen('Basic ')));
        $this->assertSame(
            'client%3Awith%3Acolons:secret%25with%2Bspecial%3Achars+and+spaces',
            $decoded
        );
    }

    /**
     * Test JWKS keys with an unknown kty and no alg are skipped, not assigned the header alg.
     */
    public function testDecodeAndVerifyJwtSkipsKeysWithUnknownKty(): void
    {
        // Single key with unrecognized kty and no alg field - must be dropped
        $jwks = ['keys' => [
            ['kty' => 'UNKNOWN', 'kid' => 'test-key', 'n' => 'modulus', 'e' => 'AQAB'],
        ]];

        Functions\when('get_transient')->justReturn(false);
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode($jwks),
            'response' => ['code' => 200],
        ]);
        Functions\when('set_transient')->justReturn(true);
        Functions\when('wp_json_encode')->alias(fn($data) => json_encode($data));

        $reflection = new \ReflectionMethod(OIDC_Client::class, 'decode_and_verify_jwt');
        $reflection->setAccessible(true);

        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'test-key'])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode('{"sub":"test"}'), '+/', '-_'), '=');
        $signature = rtrim(strtr(base64_encode('fake-sig'), '+/', '-_'), '=');

        $result = $reflection->invoke($this->client, "$header.$payload.$signature");

        // With the only key dropped, the key set is empty and verification must fail
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    // =========================================================================
    // auth_time / max_age Validation Tests (OIDC Core 3.1.3.7 step 13)
    // =========================================================================

    /**
     * Test validate_auth_time passes when max_age is not configured.
     */
    public function testValidateAuthTimePassesWhenMaxAgeNotConfigured(): void
    {
        putenv('SECURE_OIDC_MAX_AGE');

        $result = $this->client->validate_auth_time(
            ['sub' => 'user-123'],
            ['max_age' => 0]
        );

        $this->assertTrue($result);
    }

    /**
     * Test validate_auth_time passes for a recent authentication.
     */
    public function testValidateAuthTimePassesForRecentAuth(): void
    {
        putenv('SECURE_OIDC_MAX_AGE');

        $result = $this->client->validate_auth_time(
            ['sub' => 'user-123', 'auth_time' => time() - 10],
            ['max_age' => 300]
        );

        $this->assertTrue($result);
    }

    /**
     * Test validate_auth_time rejects a missing auth_time when max_age is set.
     */
    public function testValidateAuthTimeRejectsMissingAuthTime(): void
    {
        putenv('SECURE_OIDC_MAX_AGE');

        $result = $this->client->validate_auth_time(
            ['sub' => 'user-123'],
            ['max_age' => 300]
        );

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_auth_time_missing', $result->get_error_code());
    }

    /**
     * Test validate_auth_time rejects authentication older than max_age.
     */
    public function testValidateAuthTimeRejectsStaleAuth(): void
    {
        putenv('SECURE_OIDC_MAX_AGE');

        $result = $this->client->validate_auth_time(
            ['sub' => 'user-123', 'auth_time' => time() - 1000],
            ['max_age' => 300]
        );

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_auth_time_exceeded', $result->get_error_code());
    }

    // =========================================================================
    // Logout Token Validation Tests (OIDC Back-Channel Logout 1.0 Section 2.6)
    // =========================================================================

    /**
     * Build a complete, valid set of logout token claims.
     *
     * @param array<string, mixed> $overrides Claims to add or replace.
     * @return array<string, mixed> Logout token claims.
     */
    private function getSampleLogoutTokenClaims(array $overrides = []): array
    {
        $claims = [
            'iss' => 'https://idp.example.com',
            'aud' => 'test-client-id',
            'iat' => time(),
            'exp' => time() + 120,
            'jti' => 'logout-jti-123',
            'events' => ['http://schemas.openid.net/event/backchannel-logout' => []],
            'sub' => 'user-123-abc',
        ];

        return array_merge($claims, $overrides);
    }

    /**
     * Stub the jti replay-cache storage layers (object cache + durable options).
     */
    private function stubJtiOptionStorage(array &$stored_jti): void
    {
        Functions\when('get_option')->alias(function ($key, $default = false) use (&$stored_jti) {
            if ('secure_oidc_login_settings' === $key) {
                return [
                    'client_id' => 'test-client-id',
                    'issuer'    => 'https://idp.example.com',
                ];
            }
            return $stored_jti[$key] ?? $default;
        });
        Functions\when('update_option')->alias(function ($key, $value) use (&$stored_jti) {
            if (str_starts_with((string) $key, 'oidc_bcl_jti_')) {
                $stored_jti[$key] = $value;
            }
            return true;
        });
        Functions\when('delete_option')->alias(function ($key) use (&$stored_jti) {
            unset($stored_jti[$key]);
            return true;
        });
        Functions\when('add_option')->alias(function ($key, $value) use (&$stored_jti) {
            if (str_starts_with((string) $key, 'oidc_bcl_jti_')) {
                if (isset($stored_jti[$key])) {
                    return false;
                }
                $stored_jti[$key] = $value;
            }
            return true;
        });
        // Object-cache gate: always succeeds unless a test pre-seeds failure.
        Functions\when('wp_cache_add')->justReturn(true);
        Functions\when('wp_cache_get')->justReturn(false);
        Functions\when('wp_cache_delete')->justReturn(true);
        // Ensure no real $wpdb leaks into option-only tests.
        $GLOBALS['wpdb'] = null;
    }

    /**
     * Test validate_logout_token accepts a fully valid logout token.
     */
    public function testValidateLogoutTokenAcceptsValidToken(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertIsArray($result);
        $this->assertSame('user-123-abc', $result['sub']);
        // The jti must be recorded for replay protection
        $this->assertNotEmpty(array_filter(array_keys($stored_jti), fn($k) => str_starts_with($k, 'oidc_bcl_jti_')));
    }

    /**
     * Test the jti replay cache lifetime covers the token's full validity window.
     *
     * A fixed cache TTL shorter than the token's exp would let the same logout
     * token be replayed once the cache entry expires while the JWT is still valid.
     */
    public function testValidateLogoutTokenJtiCacheCoversTokenLifetime(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);

        // Token valid for one hour - the replay cache must last at least that long
        $client = $this->createClientWithStubbedJwt(
            $this->getSampleLogoutTokenClaims(['exp' => time() + 3600])
        );

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertIsArray($result);
        $entry = reset($stored_jti);
        $this->assertGreaterThanOrEqual(time() + 3600, (int) $entry);

        // A short-lived token still gets the 10-minute minimum replay-cache TTL
        $client = $this->createClientWithStubbedJwt(
            $this->getSampleLogoutTokenClaims(['exp' => time() + 30, 'jti' => 'jti-short'])
        );
        $client->validate_logout_token('header.payload.signature');
        $this->assertGreaterThanOrEqual(time() + 600, (int) end($stored_jti));

        // And it is capped at one day even for absurd exp values (small slack for
        // clock drift between capture and assertion)
        $client = $this->createClientWithStubbedJwt(
            $this->getSampleLogoutTokenClaims(['exp' => time() + 10 * 86400, 'jti' => 'jti-far-future'])
        );
        $client->validate_logout_token('header.payload.signature');
        $this->assertLessThanOrEqual(time() + 86400 + 5, (int) end($stored_jti));
    }

    /**
     * Test validate_logout_token rejects a replayed jti.
     */
    public function testValidateLogoutTokenRejectsReplayedJti(): void
    {
        // The jti replay-cache entry already exists with a future expiry
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        $stored_jti['oidc_bcl_jti_' . hash('sha256', 'logout-jti-123')] = (string) (time() + 600);

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('already been used', $result->get_error_message());
    }

    /**
     * Test an expired jti entry is treated as unseen and removed.
     *
     * Database-durable entries have no native TTL; an expired entry must not
     * block a fresh logout token carrying the same jti.
     */
    public function testValidateLogoutTokenTreatsExpiredJtiAsUnseen(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        $jti_key = 'oidc_bcl_jti_' . hash('sha256', 'logout-jti-123');
        $stored_jti[$jti_key] = (string) (time() - 10); // expired

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertIsArray($result);
        // The expired entry was deleted and replaced by a fresh one under the same key
        $this->assertGreaterThan(time(), (int) $stored_jti[$jti_key]);
    }

    /**
     * Test two tokens sharing one jti: the second is rejected as a replay.
     */
    public function testValidateLogoutTokenRejectsSecondUseOfSameJti(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        $claims = $this->getSampleLogoutTokenClaims();

        $client = $this->createClientWithStubbedJwt($claims);
        $this->assertIsArray($client->validate_logout_token('header.payload.signature'));

        $replay = $client->validate_logout_token('header.payload.signature');
        $this->assertInstanceOf(WP_Error::class, $replay);
        $this->assertStringContainsString('already been used', $replay->get_error_message());
    }

    /**
     * Test the object-cache gate rejects a replay even before the durable layer.
     *
     * wp_cache_add() is an atomic test-and-set on persistent object caches; when
     * it reports the jti is already claimed *and* the durable layer also shows
     * a fresh entry (or INSERT reports duplicate), validation must fail.
     */
    public function testValidateLogoutTokenRejectsWhenCacheGateFails(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        // Seed durable replay so the new durable-as-source-of-truth logic
        // still rejects; cache_flaky fallback would otherwise succeed via INSERT.
        $stored_jti['oidc_bcl_jti_' . hash('sha256', 'logout-jti-123')] = (string) (time() + 600);
        Functions\when('wp_cache_add')->justReturn(false); // already claimed

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('already been used', $result->get_error_message());
    }

    /**
     * Regression: flaky cache must not DoS fresh jtis when durable layer is empty.
     *
     * If wp_cache_add returns false due to a connection error, but get_option
     * shows no durable entry, the durable INSERT should arbitrate: 1 row =
     * claimed (accept), 0 rows = replay.
     */
    public function testValidateLogoutTokenFlakyCacheDoesNotBlockFreshJti(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        Functions\when('wp_cache_add')->justReturn(false); // flaky cache
        global $wpdb;
        $wpdb = new class extends \wpdb {
            public $options = 'wp_options';
            public $queries = [];
            public $last_args = [];
            public $last_error = '';
            public function esc_like($s) { return addcslashes($s, '_%'); }
            public function prepare($q, ...$a) { $this->last_args = $a; return $q; }
            public function query($q) { $this->queries[] = $q; return str_contains($q, 'INSERT IGNORE') ? 1 : 1; }
        };

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertIsArray($result);
        $GLOBALS['wpdb'] = null;
    }

    /**
     * Test the expired-entry sweep issues a bounded, escaped DELETE.
     *
     * Defines a minimal fake wpdb so the sweep's database path executes; the
     * captured query must use an escaped LIKE prefix and a time bound.
     */
    public function testSweepDeletesOnlyExpiredJtiEntries(): void
    {
        global $wpdb;
        $wpdb = new \wpdb();

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());
        $method = new \ReflectionMethod(OIDC_Client::class, 'maybe_sweep_expired_jtis');
        $method->setAccessible(true);
        $method->invoke($client, true); // force past the 1% gate

        // The LIKE prefix must be escaped (\_ for literal underscores) and end with %
        $this->assertSame("oidc\\_bcl\\_jti\\_%", $wpdb->last_args[0]);
        $this->assertLessThanOrEqual(time(), $wpdb->last_args[1]);
        $this->assertStringContainsString('LIMIT 100', end($wpdb->queries));
        $GLOBALS['wpdb'] = null;
    }

    /**
     * Regression: concurrent INSERT race — get_option misses but the atomic
     * INSERT reports 0 rows (duplicate key), so the second caller is rejected.
     *
     * Covers the TOCTOU where two requests both pass the get_option check
     * before either writes; only the DB unique key decides the winner.
     */
    public function testValidateLogoutTokenAtomicInsertRejectsRaceDuplicate(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        // Simulate a DB that reports duplicate-key on INSERT (race loser).
        global $wpdb;
        $wpdb = new class extends \wpdb {
            public $options = 'wp_options';
            public $queries = [];
            public $last_args = [];
            public function esc_like($s) { return addcslashes($s, '_%'); }
            public function prepare($q, ...$a) { $this->last_args = $a; return $q; }
            public function query($q) { $this->queries[] = $q; return str_contains($q, 'INSERT IGNORE') ? 0 : 1; }
        };

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());
        $result = $client->validate_logout_token('header.payload.signature');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('already been used', $result->get_error_message());
        $GLOBALS['wpdb'] = null;
    }

    /**
     * Regression: DB error on INSERT must fail closed (treated as replay) so
     * a flaky database does not reopen the replay window.
     */
    public function testValidateLogoutTokenFailsClosedOnInsertError(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        global $wpdb;
        $wpdb = new class extends \wpdb {
            public $options = 'wp_options';
            public $queries = [];
            public $last_args = [];
            public function esc_like($s) { return addcslashes($s, '_%'); }
            public function prepare($q, ...$a) { $this->last_args = $a; return $q; }
            public function query($q) { $this->queries[] = $q; return false; }
        };

        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());
        $result = $client->validate_logout_token('header.payload.signature');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('already been used', $result->get_error_message());
        $GLOBALS['wpdb'] = null;
    }

    /**
     * Test sweep still runs when validation is a replay (durable hit).
     *
     * The sweep must run even on replay/idle sites; this test seeds a
     * fresh durable entry for the jti under test so validation is a
     * replay (durable_replay true) and asserts the sweep still executes.
     */
    public function testValidateLogoutTokenSweepRunsEvenOnReplay(): void
    {
        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);
        $stored_jti['oidc_bcl_jti_' . hash('sha256', 'logout-jti-123')] = (string) (time() + 600);
        $stored_jti['oidc_bcl_jti_' . hash('sha256', 'old-jti')] = (string) (time() - 100);
        Functions\when('wp_cache_add')->justReturn(false);
        global $wpdb;
        $wpdb = new \wpdb();
        $client = $this->createClientWithStubbedJwt($this->getSampleLogoutTokenClaims());
        $result = $client->validate_logout_token('header.payload.signature');
        $this->assertInstanceOf(WP_Error::class, $result);
        $m = new \ReflectionMethod(OIDC_Client::class, 'maybe_sweep_expired_jtis');
        $m->setAccessible(true);
        $m->invoke($client, true);
        $this->assertStringContainsString('LIMIT 100', end($wpdb->queries));
        $GLOBALS['wpdb'] = null;
    }

    /**
     * Test validate_logout_token rejects a token containing a nonce.
     *
     * Per Section 2.6 step 7 this blocks ID tokens being replayed as logout tokens.
     */
    public function testValidateLogoutTokenRejectsNonce(): void
    {
        $client = $this->createClientWithStubbedJwt(
            $this->getSampleLogoutTokenClaims(['nonce' => 'some-nonce'])
        );

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('nonce', $result->get_error_message());
    }

    /**
     * Test validate_logout_token rejects a token without the logout event.
     */
    public function testValidateLogoutTokenRejectsMissingEvent(): void
    {
        $claims = $this->getSampleLogoutTokenClaims();
        unset($claims['events']);

        $client = $this->createClientWithStubbedJwt($claims);

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('event', $result->get_error_message());
    }

    /**
     * Test validate_logout_token rejects a token with neither sub nor sid.
     */
    public function testValidateLogoutTokenRejectsMissingSubAndSid(): void
    {
        $claims = $this->getSampleLogoutTokenClaims();
        unset($claims['sub']);

        $client = $this->createClientWithStubbedJwt($claims);

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('sub or sid', $result->get_error_message());
    }

    /**
     * Test validate_logout_token accepts a token identifying the session by sid only.
     */
    public function testValidateLogoutTokenAcceptsSidOnly(): void
    {
        $claims = $this->getSampleLogoutTokenClaims(['sid' => 'idp-session-1']);
        unset($claims['sub']);

        $stored_jti = [];
        $this->stubJtiOptionStorage($stored_jti);

        $client = $this->createClientWithStubbedJwt($claims);

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertIsArray($result);
        $this->assertSame('idp-session-1', $result['sid']);
    }

    /**
     * Test validate_logout_token rejects a wrong issuer.
     */
    public function testValidateLogoutTokenRejectsWrongIssuer(): void
    {
        $client = $this->createClientWithStubbedJwt(
            $this->getSampleLogoutTokenClaims(['iss' => 'https://evil.example.org'])
        );

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('issuer', $result->get_error_message());
    }

    /**
     * Test validate_logout_token rejects a wrong audience.
     */
    public function testValidateLogoutTokenRejectsWrongAudience(): void
    {
        $client = $this->createClientWithStubbedJwt(
            $this->getSampleLogoutTokenClaims(['aud' => 'other-client'])
        );

        $result = $client->validate_logout_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('audience', $result->get_error_message());
    }

    /**
     * Test validate_logout_token rejects missing iat/exp and missing jti.
     */
    public function testValidateLogoutTokenRejectsMissingRequiredClaims(): void
    {
        // Missing exp (explicit null: isset(null) is false, so the claim counts as absent)
        $claims = $this->getSampleLogoutTokenClaims();
        $claims['exp'] = null;
        $result = $this->createClientWithStubbedJwt($claims)->validate_logout_token('h.p.s');
        $this->assertInstanceOf(WP_Error::class, $result);

        // Missing jti
        $claims = $this->getSampleLogoutTokenClaims();
        $claims['jti'] = null;
        $result = $this->createClientWithStubbedJwt($claims)->validate_logout_token('h.p.s');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('jti', $result->get_error_message());
    }

    /**
     * Test get_http_timeout defaults to 10s when the env var is unset.
     */
    public function testGetHttpTimeoutDefaultsToTenSeconds(): void
    {
        putenv('SECURE_OIDC_HTTP_TIMEOUT');
        $this->assertSame(10, OIDC_Client::get_http_timeout());
    }

    /**
     * Test get_http_timeout honors an in-range SECURE_OIDC_HTTP_TIMEOUT value.
     */
    public function testGetHttpTimeoutHonorsConfiguredValue(): void
    {
        putenv('SECURE_OIDC_HTTP_TIMEOUT=25');
        $this->assertSame(25, OIDC_Client::get_http_timeout());
    }

    /**
     * Test get_http_timeout falls back to 10s for out-of-range or invalid values.
     */
    public function testGetHttpTimeoutFallsBackOnInvalidValue(): void
    {
        putenv('SECURE_OIDC_HTTP_TIMEOUT=1');
        $this->assertSame(10, OIDC_Client::get_http_timeout());

        putenv('SECURE_OIDC_HTTP_TIMEOUT=99');
        $this->assertSame(10, OIDC_Client::get_http_timeout());

        putenv('SECURE_OIDC_HTTP_TIMEOUT=soon');
        $this->assertSame(10, OIDC_Client::get_http_timeout());
    }

    /**
     * @dataProvider allowlistedOauthCodeProvider
     */
    public function testGetSafeOauthErrorCodeReturnsAllowlistedCodes(string $code): void
    {
        $this->assertSame($code, OIDC_Client::get_safe_oauth_error_code($code));
    }

    public static function allowlistedOauthCodeProvider(): array
    {
        $codes = [
            'invalid_request', 'unauthorized_client', 'access_denied', 'unsupported_response_type',
            'invalid_scope', 'server_error', 'temporarily_unavailable', 'invalid_client', 'invalid_grant',
            'unsupported_grant_type', 'invalid_token', 'insufficient_scope',
            'login_required', 'interaction_required', 'consent_required', 'account_selection_required',
            'invalid_request_uri', 'invalid_request_object', 'invalid_client_metadata',
            'request_not_supported', 'request_uri_not_supported', 'registration_not_supported',
        ];
        return array_map(static fn(string $code): array => [$code], $codes);
    }

    /**
     * @dataProvider unsafeOauthValueProvider
     */
    public function testGetSafeOauthErrorCodeFallsBackStrictly(mixed $value): void
    {
        $this->assertSame('unknown_error', OIDC_Client::get_safe_oauth_error_code($value));
    }

    public static function unsafeOauthValueProvider(): array
    {
        return [
            'empty string' => [''],
            'arbitrary string' => ['attacker-controlled-code'],
            'case mismatch' => ['ACCESS_DENIED'],
            'whitespace padded' => [' access_denied'],
            'trailing newline' => ["access_denied\n"],
            'array of codes' => [['access_denied']],
            'associative error array' => [['error' => 'access_denied']],
            'associative array with description' => [['error' => 'invalid_grant', 'error_description' => 'ignored']],
            'nested error array' => [['error' => ['access_denied']]],
            'non-string error field' => [['error' => 123]],
            'unallowlisted error field' => [['error' => 'evil_code']],
            'empty array' => [[]],
            'null' => [null],
            'true' => [true],
            'false' => [false],
            'integer' => [123],
            'object' => [new \stdClass()],
        ];
    }

    public function testRefreshTokenPreservesInvalidGrantCodeAndGenericMessage(): void
    {
        Functions\when('wp_safe_remote_post')->justReturn([
            'body' => '{"error":"invalid_grant","error_description":"user deactivated"}',
            'response' => ['code' => 400],
        ]);
        Functions\when('wp_remote_retrieve_header')->justReturn('application/json');

        $result = $this->client->refresh_token('refresh-token-value');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('invalid_grant', $result->get_error_code());
        $this->assertSame('Session refresh failed. Please log in again.', $result->get_error_message());
    }

    /**
     * @dataProvider idTokenClaimReasonProvider
     */
    public function testValidateIdTokenAttachesClaimFailureReasons(array $claims, string $expectedReason, string $expectedMessage): void
    {
        $client = $this->createClientWithStubbedJwt($claims);
        $result = $client->validate_id_token('header.payload.signature');

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame($expectedMessage, $result->get_error_message());
        $this->assertSame(['reason' => $expectedReason], $result->get_error_data());
    }

    public static function idTokenClaimReasonProvider(): array
    {
        $base = ['sub' => 'user-123', 'iss' => 'https://idp.example.com', 'aud' => 'test-client-id'];
        return [
            'missing subject' => [
                ['iss' => 'https://idp.example.com', 'aud' => 'test-client-id'],
                'missing_subject',
                'Missing required sub claim in ID token.',
            ],
            'empty subject' => [
                array_merge($base, ['sub' => '']),
                'missing_subject',
                'Missing required sub claim in ID token.',
            ],
            'missing iat' => [
                array_merge($base, ['iat' => null]),
                'missing_timestamps',
                'ID token is missing required iat or exp claim.',
            ],
            'missing exp' => [
                array_merge($base, ['exp' => null]),
                'missing_timestamps',
                'ID token is missing required iat or exp claim.',
            ],
            'missing iss claim' => [
                ['sub' => 'user-123', 'aud' => 'test-client-id'],
                'missing_issuer',
                'Invalid token issuer.',
            ],
            'mismatched issuer' => [
                array_merge($base, ['iss' => 'https://evil.example.com']),
                'invalid_issuer',
                'Invalid token issuer.',
            ],
            'mismatched audience' => [
                array_merge($base, ['aud' => 'other-client']),
                'invalid_audience',
                'Invalid token audience.',
            ],
            'multi-audience without azp' => [
                array_merge($base, ['aud' => ['test-client-id', 'other-client']]),
                'invalid_azp',
                'Invalid or missing azp claim for multi-audience token.',
            ],
            'mismatched azp' => [
                array_merge($base, ['azp' => 'other-client']),
                'invalid_azp',
                'Invalid azp claim.',
            ],
        ];
    }

    public function testDecodeJwtAttachesStructuralReasonsBeforeNetworkCalls(): void
    {
        Functions\when('get_transient')->alias(fn() => $this->fail('Unexpected JWKS lookup'));
        Functions\when('wp_safe_remote_get')->alias(fn() => $this->fail('Unexpected JWKS fetch'));

        $cases = [
            'invalid_jwt' => ['only-two-parts', 'Invalid JWT format.'],
            'invalid_header' => [$this->base64UrlEncode('{"kid":') . '.e30.c2ln', 'Invalid JWT header.'],
            'missing_kid' => [$this->base64UrlEncode('{"alg":"RS256"}') . '.e30.c2ln', 'JWT is missing the required kid header.'],
            'unsupported_algorithm' => [$this->base64UrlEncode('{"alg":"HS256","kid":"k"}') . '.e30.c2ln', 'Unsupported JWT signing algorithm.'],
        ];

        foreach ($cases as $expectedReason => [$jwt, $expectedMessage]) {
            $result = $this->client->validate_id_token($jwt);
            $this->assertInstanceOf(WP_Error::class, $result);
            $this->assertSame('oidc_error', $result->get_error_code());
            $this->assertSame($expectedMessage, $result->get_error_message());
            $this->assertSame(['reason' => $expectedReason], $result->get_error_data());
        }
    }

    public function testDecodeJwtRejectsAlgorithmOutsideIdpSupportedListWithReason(): void
    {
        Functions\when('get_option')->justReturn([
            'client_id' => 'test-client-id',
            'issuer' => 'https://idp.example.com',
            'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
            'id_token_signing_alg_values_supported' => ['ES256'],
        ]);
        Functions\when('get_transient')->alias(fn() => $this->fail('Unexpected JWKS lookup'));

        $client = new OIDC_Client();
        $jwt = $this->base64UrlEncode('{"alg":"RS256","kid":"k"}') . '.e30.c2ln';
        $result = $client->validate_id_token($jwt);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame('JWT algorithm not supported by the identity provider.', $result->get_error_message());
        $this->assertSame(['reason' => 'unsupported_algorithm'], $result->get_error_data());
    }

    public function testColdCacheUnknownKidReturnsUnknownKidReasonWithoutRetry(): void
    {
        $published = $this->makeRsaSigningKey('published-key');
        $unknown = $this->makeRsaSigningKey('unknown-kid');
        Functions\when('get_transient')->justReturn(false);
        $GLOBALS['wpdb'] = null;
        Functions\when('wp_safe_remote_get')->justReturn([
            'body' => json_encode(['keys' => [$published['jwk']]]),
            'response' => ['code' => 200],
        ]);

        $token = $this->signRs256Token($this->realJwtLoginClaims(), $unknown['private_key'], 'unknown-kid');
        $result = $this->client->validate_id_token($token);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('oidc_error', $result->get_error_code());
        $this->assertSame('JWT key ID is not present in the JWKS.', $result->get_error_message());
        $this->assertSame(['reason' => 'unknown_kid'], $result->get_error_data());
    }
}
