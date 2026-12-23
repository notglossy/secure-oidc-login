<?php
/**
 * Minimal Multisite runtime for the plugin entry point, without Composer or PHPUnit.
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit;
}

define('ABSPATH', __DIR__ . '/');
[, $account, $scope] = $argv;
$plugin = dirname(__DIR__, 2) . '/secure-oidc-login.php';
$hooks = [];
$activation = [];
$userAccess = [];

function is_multisite(): bool
{
    return true;
}

function register_activation_hook(string $file, callable $callback): void
{
    $GLOBALS['activation'][$file][] = $callback;
}

function add_action(string $hook, callable $callback): void
{
    $GLOBALS['hooks'][$hook][] = $callback;
}

function add_filter(string $hook, callable $callback): void
{
    add_action($hook, $callback);
}

function esc_html__(string $message): string
{
    return htmlspecialchars($message, ENT_QUOTES, 'UTF-8');
}

function wp_die(string $message): never
{
    throw new RuntimeException($message);
}

function current_user_can(string $capability): bool
{
    return match ($GLOBALS['account']) {
        'super-admin' => $capability === 'manage_network_plugins',
        'admin' => $capability === 'manage_options',
        default => false,
    };
}

function is_super_admin(): bool
{
    return $GLOBALS['account'] === 'super-admin';
}

function is_user_member_of_blog(): bool
{
    return $GLOBALS['account'] !== 'nonmember';
}

function get_user_by(): false|object
{
    $GLOBALS['userAccess'][] = __FUNCTION__;
    return false;
}

function update_user_meta(): bool
{
    $GLOBALS['userAccess'][] = __FUNCTION__;
    return false;
}

function wp_set_auth_cookie(): void
{
    $GLOBALS['userAccess'][] = __FUNCTION__;
}

if ($scope === 'active') {
    $_GET['oidc_callback'] = '1';
}
require $plugin;

$result = [];
if ($scope === 'active') {
    foreach (['admin_notices', 'network_admin_notices'] as $hook) {
        ob_start();
        foreach ($hooks[$hook] ?? [] as $callback) {
            $callback();
        }
        $result[$hook] = ob_get_clean();
    }
} else {
    $result['refusal'] = '';
    try {
        foreach ($activation[$plugin] ?? [] as $callback) {
            $callback($scope === 'network');
        }
    } catch (RuntimeException $exception) {
        $result['refusal'] = $exception->getMessage();
    }
}

$result['hooks'] = array_keys($hooks);
$result['userAccess'] = $userAccess;
$result['dependencies'] = array_values(array_diff(get_included_files(), [__FILE__, $plugin]));
echo json_encode($result, JSON_THROW_ON_ERROR);
