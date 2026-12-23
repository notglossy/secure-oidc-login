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

function is_multisite(): bool
{
    return true;
}

function register_activation_hook(string $file, callable $callback): void
{
    $GLOBALS['activation'][$file][] = $callback;
}

function register_deactivation_hook(string $file, callable $callback): void
{
    $GLOBALS['deactivation'][$file] = $callback;
}

function plugin_basename(string $file): string
{
    return 'secure-oidc-login/' . basename($file);
}

function load_plugin_textdomain(string $domain, bool $deprecated, string $path): void
{
    $GLOBALS['translations'][$domain] = $path;
}

function add_action(string $hook, callable $callback): void
{
    $GLOBALS['hooks'][$hook][] = $callback;
}

function add_filter(string $hook, callable $callback): void
{
    add_action($hook, $callback);
}

function esc_html__(string $message, string $domain): string
{
    if (($GLOBALS['translations'][$domain] ?? null) !== 'secure-oidc-login/languages') {
        throw new LogicException('Message rendered before loading translations.');
    }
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
} elseif ($scope === 'deactivate') {
    $wpdb = new class {
        public string $options = 'wp_2_options';
        public array $queries = [];

        public function esc_like(string $value): string
        {
            return addcslashes($value, '_%\\');
        }

        public function prepare(string $sql, string ...$args): string
        {
            return vsprintf($sql, $args);
        }

        public function query(string $sql): void
        {
            $this->queries[] = $sql;
        }
    };
    $deactivation[$plugin]();
    $result['queries'] = $wpdb->queries;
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
$result['dependencies'] = array_values(array_diff(get_included_files(), [__FILE__, $plugin]));
echo json_encode($result, JSON_THROW_ON_ERROR);
