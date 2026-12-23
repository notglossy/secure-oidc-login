<?php
/**
 * Multisite activation and already-active installations.
 *
 * @package SecureOIDCLogin\Tests\Unit\Plugin
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Unit\Plugin;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class OIDCMultisiteTest extends TestCase
{
    public function testActivationIsRefusedForBothScopes(): void
    {
        foreach (['site', 'network'] as $scope) {
            $result = $this->loadPlugin('super-admin', $scope);
            $this->assertSingleSiteMessage($result['refusal']);
            $this->assertStringContainsString('cannot be activated', $result['refusal']);
        }
    }

    public static function accounts(): array
    {
        return [
            'network administrator' => ['super-admin', 'network_admin_notices'],
            'site administrator' => ['admin', 'admin_notices'],
            'member' => ['member', null],
            'nonmember' => ['nonmember', null],
        ];
    }

    #[DataProvider('accounts')]
    public function testActivePluginOnlyShowsAdministratorNotices(string $account, ?string $notice): void
    {
        $result = $this->loadPlugin($account);
        $this->assertEqualsCanonicalizing(['admin_notices', 'network_admin_notices'], $result['hooks']);
        if ($notice === null) {
            $this->assertSame('', $result['admin_notices']);
            $this->assertSame('', $result['network_admin_notices']);
            return;
        }

        $this->assertSingleSiteMessage($result[$notice]);
        $this->assertStringContainsString('not running', $result[$notice]);
        $this->assertStringContainsStringIgnoringCase('deactivate', $result[$notice]);
    }

    private function assertSingleSiteMessage(string $message): void
    {
        $this->assertStringContainsString('Secure OIDC Login', $message);
        $this->assertStringContainsStringIgnoringCase('single-site', $message);
        $this->assertStringContainsStringIgnoringCase('multisite', $message);
    }

    private function loadPlugin(string $account, string $scope = 'active'): array
    {
        // PHPUnit's own process isolation still loads the suite bootstrap.
        $fixture = dirname(__DIR__, 2) . '/fixtures/multisite.php';
        $command = [PHP_BINARY, '-n', $fixture, $account, $scope];
        exec(implode(' ', array_map('escapeshellarg', $command)) . ' 2>&1', $lines, $status);
        $output = implode("\n", $lines);
        $this->assertSame(0, $status, $output);
        $result = json_decode($output, true, flags: JSON_THROW_ON_ERROR);
        $this->assertSame([], $result['dependencies']);
        $this->assertSame([], $result['userAccess']);
        return $result;
    }
}
