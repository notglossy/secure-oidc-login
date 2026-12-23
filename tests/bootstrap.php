<?php
/**
 * PHPUnit bootstrap file for Secure OIDC Login plugin tests.
 *
 * @package SecureOIDCLogin\Tests
 */

declare(strict_types=1);

// Start the plugin and any child processes without the host's OIDC configuration.
foreach (array_keys(getenv()) as $name) {
    if (str_starts_with((string) $name, 'SECURE_OIDC_')) {
        putenv($name);
        unset($_ENV[$name], $_SERVER[$name]);
    }
}
unset($name);

// Load Composer autoloader
$autoloader = dirname(__DIR__) . '/vendor/autoload.php';
if (!file_exists($autoloader)) {
    echo 'Please run "composer install" before running tests.' . PHP_EOL;
    exit(1);
}
require_once $autoloader;

// Initialize Brain Monkey
require_once dirname(__DIR__) . '/vendor/antecedent/patchwork/Patchwork.php';

// Define WordPress constants needed by the plugin
if (!defined('ABSPATH')) {
    define('ABSPATH', '/var/www/html/');
}

// Define WordPress authentication constants for crypto tests
if (!defined('SECURE_AUTH_KEY')) {
    define('SECURE_AUTH_KEY', 'test-secure-auth-key-for-unit-tests-only');
}

if (!defined('SECURE_AUTH_SALT')) {
    define('SECURE_AUTH_SALT', 'test-secure-auth-salt-for-unit-tests-only');
}

// Define WordPress time constants for rate limiter
if (!defined('MINUTE_IN_SECONDS')) {
    define('MINUTE_IN_SECONDS', 60);
}

if (!defined('HOUR_IN_SECONDS')) {
    define('HOUR_IN_SECONDS', 3600);
}

if (!defined('DAY_IN_SECONDS')) {
    define('DAY_IN_SECONDS', 86400);
}

// Load stubs
require_once __DIR__ . '/stubs/class-wp-error.php';
require_once __DIR__ . '/stubs/class-wp-user.php';

// Minimal wpdb stand-in for tests that exercise database-touching code paths
// (e.g. the jti replay-cache sweep). Records executed queries for assertions.
if (!class_exists('wpdb')) {
    class wpdb
    {
        public $options = 'wp_options';
        public $usermeta = 'wp_usermeta';
        public $queries = [];
        public $last_args = [];
        public function esc_like($s) { return addcslashes($s, '_%'); }
        public function prepare($q, ...$a) { $this->last_args = $a; return $q; }
        public $var = null;
        public function get_var($q) {
            $this->queries[] = $q;
            // No previous identity reset and no active credential writers.
            return str_contains($q, $this->options) ? '0' : $this->var;
        }
        public $col = [];
        public $last_error = '';
        public function get_col($q) { $this->queries[] = $q; return $this->col; }
        public function query($q) { $this->queries[] = $q; return 1; }
    }
}
require_once __DIR__ . '/stubs/class-wp-rest-controller.php';
require_once __DIR__ . '/stubs/class-wp-rest-request.php';
require_once __DIR__ . '/stubs/class-wp-rest-response.php';
require_once __DIR__ . '/stubs/class-wp-rest-server.php';
require_once __DIR__ . '/stubs/class-wp-session-tokens.php';

// Boot the production plugin with WordPress path, option, and hook functions
// stubbed. This also supports the plugin's unconditional singleton bootstrap.
\Brain\Monkey\setUp();
\Brain\Monkey\Functions\stubs([
    'is_multisite' => static fn() => false,
    'plugin_dir_path' => static fn($file) => dirname(__DIR__) . '/',
    'plugin_dir_url' => static fn($file) => 'https://example.com/wp-content/plugins/secure-oidc-login/',
    'get_option' => static fn($option, $default = false) => $default,
    'add_action' => static fn() => null,
    'add_filter' => static fn() => null,
    'register_activation_hook' => static fn() => null,
    'register_deactivation_hook' => static fn() => null,
]);
require_once dirname(__DIR__) . '/secure-oidc-login.php';
\Brain\Monkey\tearDown();

// Load plugin class files
require_once dirname(__DIR__) . '/includes/class-oidc-url.php';
require_once dirname(__DIR__) . '/includes/class-oidc-env.php';
require_once dirname(__DIR__) . '/includes/class-oidc-token-crypto.php';
require_once dirname(__DIR__) . '/includes/class-oidc-admin.php';
require_once dirname(__DIR__) . '/includes/class-oidc-client.php';
require_once dirname(__DIR__) . '/includes/class-oidc-state-binding.php';
require_once dirname(__DIR__) . '/includes/class-oidc-user-index.php';
require_once dirname(__DIR__) . '/includes/class-oidc-user-handler.php';
require_once dirname(__DIR__) . '/includes/class-oidc-rest-controller.php';
require_once dirname(__DIR__) . '/includes/class-oidc-rate-limiter.php';
require_once dirname(__DIR__) . '/includes/class-oidc-token-manager.php';
require_once dirname(__DIR__) . '/includes/class-oidc-token-refresh.php';
require_once dirname(__DIR__) . '/includes/class-oidc-backchannel-logout.php';
require_once dirname(__DIR__) . '/includes/class-oidc-native-login-guard.php';
