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

    public function testDeactivationCleansUpOnlyTemporarySiteOptionsWithoutLoadingRuntime(): void
    {
        $result = $this->loadPlugin('admin', 'deactivate');
        $this->assertCount(1, $result['queries']);
        $query = $result['queries'][0];
        $this->assertStringContainsString('DELETE FROM wp_2_options', $query);
        $this->assertStringContainsString('\_transient\_oidc\_%', $query);
        $this->assertStringContainsString('\_transient\_timeout\_oidc\_%', $query);
        $prefix = addcslashes(\OIDC_Token_Refresh::REFRESH_LOCK_PREFIX, '_%\\');
        $this->assertStringContainsString($prefix . '%', $query);
        $this->assertStringNotContainsString('secure_oidc_login_settings', $query);
    }

    public function testNetworkDeactivationCleansEverySiteAndRestoresOriginalSite(): void
    {
        $result = $this->loadPlugin('super-admin', 'deactivate-network');
        $this->assertSame('wp_2_options', $result['currentTable']);
        $this->assertSame(0, $result['switchDepth']);
        $this->assertCount(103, $result['queries']);
        foreach ($result['queries'] as $index => $query) {
            $id = $index + 1;
            $table = $id === 1 ? 'wp_options' : "wp_{$id}_options";
            $this->assertStringContainsString("DELETE FROM $table ", $query);
        }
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
        return $result;
    }
}
