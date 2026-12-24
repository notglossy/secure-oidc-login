<?php
declare(strict_types=1);
/**
 * Plugin Name: Secure OIDC Login
 * Plugin URI: https://github.com/notglossy/secure-oidc-login
 * Description: OpenID Connect (OIDC) authentication plugin for WordPress. Allows users to authenticate using any OIDC-compliant identity provider.
 * Version: 1.5.0
 * Requires at least: 5.8
 * Tested up to: 6.7
 * Requires PHP: 8.1
 * Author: Not Glossy
 * Author URI: https://github.com/notglossy
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: secure-oidc-login
 * Domain Path: /languages
 *
 * @package Secure_OIDC_Login
 */

// Prevent direct file access
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Load translations when the plugin initializes or displays a Multisite message. */
function secure_oidc_login_load_textdomain(): void {
	load_plugin_textdomain( 'secure-oidc-login', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' );
}

// Shared with token refresh, including when the runtime is disabled.
const SECURE_OIDC_REFRESH_LOCK_PREFIX = 'oidc_refresh_lock_';

/** Remove temporary OIDC options for the current site. */
function secure_oidc_login_cleanup_site(): void {
	global $wpdb;
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_oidc_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_oidc_' ) . '%',
			$wpdb->esc_like( SECURE_OIDC_REFRESH_LOCK_PREFIX ) . '%'
		)
	);
}

register_deactivation_hook(
	__FILE__,
	static function ( bool $network_wide ) {
		if ( ! $network_wide || ! is_multisite() ) {
			secure_oidc_login_cleanup_site();
			return;
		}

		// WordPress fires the network deactivation hook once, not once per site.
		$args = array(
			'network_id' => get_current_network_id(),
			'fields'     => 'ids',
			'number'     => 100,
			'offset'     => 0,
		);
		do {
			$site_ids = get_sites( $args );
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				try {
					secure_oidc_login_cleanup_site();
				} finally {
					restore_current_blog();
				}
			}
			$args['offset'] += $args['number'];
		} while ( count( $site_ids ) === $args['number'] );
	}
);

if ( is_multisite() ) {
	register_activation_hook(
		__FILE__,
		static function () {
			secure_oidc_login_load_textdomain();
			wp_die( esc_html__( 'Secure OIDC Login supports only single-site WordPress installations and cannot be activated on Multisite.', 'secure-oidc-login' ) );
		}
	);

	$secure_oidc_multisite_notice = static function () {
		if ( ! current_user_can( 'manage_options' ) && ! current_user_can( 'manage_network_plugins' ) ) {
			return;
		}

		secure_oidc_login_load_textdomain();
		echo '<div class="notice notice-error"><p>';
		echo esc_html__( 'Secure OIDC Login supports only single-site WordPress installations and is not running on Multisite. Deactivate it on the Plugins screen or ask your network administrator to deactivate it.', 'secure-oidc-login' );
		echo '</p></div>';
	};
	add_action( 'admin_notices', $secure_oidc_multisite_notice );
	add_action( 'network_admin_notices', $secure_oidc_multisite_notice );
	return;
}

// Plugin version constant - used for cache busting and compatibility checks
define( 'SECURE_OIDC_LOGIN_VERSION', '1.5.0' );
// Plugin directory path constant - used for including files (has trailing slash)
define( 'SECURE_OIDC_LOGIN_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
// Plugin URL constant - used for enqueueing assets (has trailing slash)
define( 'SECURE_OIDC_LOGIN_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

// Load Composer dependencies if not already loaded by another plugin
if ( ! class_exists( 'Firebase\JWT\JWT' ) ) {
	$autoload_path = SECURE_OIDC_LOGIN_PLUGIN_DIR . 'vendor/autoload.php';
	if ( file_exists( $autoload_path ) ) {
		require_once $autoload_path;
	} else {
		// Composer dependencies not installed
		add_action(
			'admin_notices',
			function () {
				echo '<div class="notice notice-error"><p>';
				printf(
					/* translators: %s: plugin name */
					esc_html__( '%s: Composer dependencies are missing. Please run "composer install" in the plugin directory.', 'secure-oidc-login' ),
					'<strong>Secure OIDC Login</strong>'
				);
				echo '</p></div>';
			}
		);
		return; // Stop plugin execution
	}
}

require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-url.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-env.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-client.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-state-binding.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-admin.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-user-index.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-reset-guard.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-user-handler.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-token-crypto.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-rest-controller.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-rate-limiter.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-token-manager.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-token-refresh.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-backchannel-logout.php';
require_once SECURE_OIDC_LOGIN_PLUGIN_DIR . 'includes/class-oidc-native-login-guard.php';

/**
 * Main plugin class implementing OpenID Connect authentication for WordPress.
 *
 * Uses the singleton pattern to ensure only one instance exists.
 * Handles the OIDC authorization code flow with PKCE for secure authentication.
 *
 * @since 0.1.0
 */
class Secure_OIDC_Login {
	/**
	 * Name of the cookie that binds the OIDC flow to the initiating browser.
	 *
	 * @var string
	 */
	const STATE_COOKIE = 'secure_oidc_state';

	/**
	 * __Host- prefixed variant of STATE_COOKIE, used on HTTPS sites.
	 *
	 * SECURITY: The __Host- prefix makes browsers reject any Set-Cookie for this
	 * name that carries a Domain attribute or a Path other than /, so a subdomain
	 * or sibling path can never shadow or overwrite the binding secret mid-flow.
	 * The prefix is only honored with the Secure flag, hence the is_ssl() gate.
	 *
	 * @var string
	 */
	const STATE_COOKIE_HOST = '__Host-' . self::STATE_COOKIE;

	/** @var Secure_OIDC_Login|null Singleton instance */
	private static $instance = null;

	/** @var OIDC_Client Handles OIDC protocol operations */
	private $client;

	/** @var OIDC_Admin Handles admin settings UI */
	private $admin;

	/** @var OIDC_User_Handler Handles WordPress user creation/mapping */
	private $user_handler;

	/** @var OIDC_Rate_Limiter Handles rate limiting for authentication endpoints */
	private $rate_limiter;

	/** @var OIDC_Token_Manager Handles token storage and retrieval */
	private $token_manager;

	/** @var OIDC_Token_Refresh Handles automatic token refresh */
	private $token_refresh;

	/**
	 * Request-local, user-bound ID tokens preserved for single logout on revocation.
	 *
	 * @var array<int, string>
	 */
	private array $revocation_id_tokens = array();

	/**
	 * Request-local users whose wp_logout follows session revocation.
	 *
	 * @var array<int, bool>
	 */
	private array $revocation_logouts = array();

	/** @var OIDC_Native_Login_Guard Decides which password logins may proceed */
	private $native_login_guard;

	/**
	 * Get the singleton instance.
	 *
	 * @return Secure_OIDC_Login
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Load stored settings, allowing environment-only installs without an option.
	 *
	 * @return array<string, mixed> Stored settings before environment overrides.
	 */
	private static function load_settings(): array {
		$options = get_option( 'secure_oidc_login_settings', array() );
		return is_array( $options ) ? $options : array();
	}

	/**
	 * Get a plugin setting value, checking environment variables first.
	 *
	 * Environment variables take precedence over database settings for sensitive values.
	 * This allows deployments to use .env files or server configuration instead of
	 * storing secrets in the WordPress database.
	 *
	 * Supported environment variables:
	 * - SECURE_OIDC_CLIENT_ID - Overrides database client_id
	 * - SECURE_OIDC_CLIENT_SECRET - Overrides database client_secret
	 * - SECURE_OIDC_DISCOVERY_URL - Pre-populates discovery_url
	 *
	 * @since 0.1.0
	 *
	 * @param string $option_key The settings array key to retrieve (e.g., 'client_secret').
	 * @param array<string, mixed>  $options    The full options array from get_option().
	 * @param string $env_var    Optional environment variable name to check first. If empty, derives from option_key.
	 * @return string The setting value from env var or database, or empty string if not set.
	 */
	public static function get_setting( string $option_key, array $options = array(), string $env_var = '' ): string {
		// If no environment variable specified, use convention: SECURE_OIDC_{UPPERCASE_KEY}
		if ( empty( $env_var ) ) {
			$env_var = 'SECURE_OIDC_' . strtoupper( $option_key );
		}

		// Check environment variable first (takes precedence)
		$env_value = getenv( $env_var );
		if ( false !== $env_value && '' !== $env_value ) {
			return (string) $env_value;
		}

		// Fall back to database value
		return (string) ( $options[ $option_key ] ?? '' );
	}

	/**
	 * Whether this issuer advertised RFC 9207 support during discovery.
	 *
	 * @param array<string, mixed> $options Stored settings, before any environment overrides.
	 * @param string               $issuer  Effective issuer for the save or callback.
	 * @return bool Whether the authorization response must include iss.
	 */
	public static function requires_response_iss( array $options, string $issuer ): bool {
		// An ordinary save or discovery under an override can leave the stored
		// provider inactive until the environment changes, without another save.
		if ( isset( $options['authorization_response_iss_stored_issuer_hash'] )
			&& $issuer === ( $options['issuer'] ?? '' )
			&& hash( 'sha256', $issuer ) === $options['authorization_response_iss_stored_issuer_hash'] ) {
			return true;
		}

		if ( empty( $options['authorization_response_iss_parameter_supported'] ) ) {
			return false;
		}

		// Legacy environment-only sites stored an empty issuer. Keep requiring iss
		// for that override until the next save binds the flag to its issuer hash.
		if ( ! isset( $options['authorization_response_iss_issuer_hash'] ) ) {
			$stored = $options['issuer'] ?? '';
			return $issuer === ( '' === $stored ? self::get_setting( 'issuer' ) : $stored );
		}

		return hash( 'sha256', $issuer ) === $options['authorization_response_iss_issuer_hash'];
	}

	/**
	 * Get a boolean plugin setting, checking environment variables first.
	 *
	 * Recognized environment values take precedence over the stored setting.
	 * Unset, empty, or invalid environment values fall back to the stored value,
	 * then to the supplied default when the setting is absent.
	 *
	 * @param string              $option_key The settings array key to retrieve.
	 * @param array<string,mixed> $options    The full options array from get_option().
	 * @param bool                $default_value Default when neither source provides a value.
	 * @return bool The resolved setting value.
	 */
	public static function get_bool_setting( string $option_key, array $options = array(), bool $default_value = false ): bool {
		$env_value = OIDC_Env::get_bool( 'SECURE_OIDC_' . strtoupper( $option_key ) );
		if ( null !== $env_value ) {
			return $env_value;
		}

		return (bool) ( $options[ $option_key ] ?? $default_value );
	}

	/**
	 * Initialize the plugin components and register WordPress hooks.
	 */
	private function __construct() {
		$this->client        = new OIDC_Client();
		$this->admin         = new OIDC_Admin();
		$this->user_handler  = new OIDC_User_Handler();
		$this->rate_limiter  = new OIDC_Rate_Limiter();
		$this->token_manager = new OIDC_Token_Manager();
		$this->token_refresh = new OIDC_Token_Refresh( $this->client, $this->token_manager );

		$this->native_login_guard = new OIDC_Native_Login_Guard();

		add_action( 'init', array( $this, 'init' ) );
		add_action( 'init', array( $this, 'maybe_refresh_tokens' ), 20 );
		add_action( 'rest_api_init', array( $this, 'register_rest_routes' ) );
		add_action( 'login_form', array( $this, 'add_login_button' ) );
		add_action( 'login_form', array( $this, 'add_emergency_bypass_field' ) );
		add_action( 'wp_logout', array( $this, 'handle_logout' ), 10, 1 );
		add_action( 'login_head', array( $this, 'hide_native_login_form' ) );
		add_action( 'application_password_did_authenticate', array( $this->native_login_guard, 'record_application_password' ) );
		add_filter( 'authenticate', array( $this, 'block_native_authentication' ), 30, 3 );
		add_filter( 'login_errors', array( $this, 'display_login_errors' ) );

		register_activation_hook( __FILE__, array( $this, 'activate' ) );
	}

	/**
	 * Initialize plugin on WordPress init.
	 *
	 * Loads translations and handles OIDC callback/login requests.
	 */
	public function init(): void {
		secure_oidc_login_load_textdomain();

		// Handle OIDC callback from identity provider
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing flag only; the callback is authenticated by the state param + HttpOnly cookie binding, not a WP nonce.
		if ( isset( $_GET['oidc_callback'] ) && $_GET['oidc_callback'] === '1' ) {
			// Start output buffering to prevent any stray output from blocking redirects
			// The buffer will be automatically discarded when exit is called
			ob_start();
			$this->handle_callback();
		}

		// Handle OIDC login initiation from login form
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing flag only; initiate_login() issues a fresh state/PKCE challenge, so a WP nonce does not apply.
		if ( isset( $_GET['oidc_login'] ) && $_GET['oidc_login'] === '1' ) {
			$this->initiate_login();
		}
	}

	/**
	 * Register REST API routes.
	 *
	 * Instantiates the REST controller and registers its routes.
	 *
	 * @since 0.6.0
	 */
	public function register_rest_routes(): void {
		$controller = new OIDC_REST_Controller();
		$controller->register_routes();
	}

	/**
	 * Add SSO login button to the WordPress login form.
	 *
	 * Only displays if OIDC is properly configured.
	 */
	public function add_login_button(): void {
		$options = self::load_settings();

		// Check for required settings, including environment variables
		$client_id              = self::get_setting( 'client_id', $options );
		$authorization_endpoint = self::get_setting( 'authorization_endpoint', $options );

		if ( empty( $client_id ) || empty( $authorization_endpoint ) ) {
			return;
		}

		// Setup login button
		$button_text = self::get_setting( 'login_button_text', $options );
		if ( empty( $button_text ) ) {
			$button_text = __( 'Login with SSO', 'secure-oidc-login' );
		}
		$login_url = add_query_arg( 'oidc_login', '1', wp_login_url() );

		// Check if native login is disabled (keep if-then for clarity)
		$disable_native = self::get_bool_setting( 'disable_native_login', $options ) && ! $this->is_emergency_bypass_active();

		if ( $disable_native ) {
			// OIDC-only mode: Display button prominently (replaces form fields)
			?>
			<p class="oidc-button-container" style="text-align: center;">
				<a href="<?php echo esc_url( $login_url ); ?>" class="button button-primary button-large" style="width: 100%;">
					<?php echo esc_html( $button_text ); ?>
				</a>
			</p>
			<?php
		} else {
			// Hybrid mode: Display button as alternative
			?>
			<div style="margin: 20px 0; text-align: center;">
				<p style="margin-bottom: 10px;"><?php echo esc_html__( 'Or', 'secure-oidc-login' ); ?></p>
				<a href="<?php echo esc_url( $login_url ); ?>" class="button button-primary button-large" style="width: 100%;">
					<?php echo esc_html( $button_text ); ?>
				</a>
			</div>
			<?php
		}
	}

	/**
	 * Add hidden field to preserve emergency bypass parameter in login form.
	 *
	 * When the login page is accessed with ?native=1, this adds a hidden field
	 * to ensure the parameter is preserved when the form is submitted via POST.
	 */
	public function add_emergency_bypass_field(): void {
		if ( $this->is_emergency_bypass_active() ) {
			echo '<input type="hidden" name="native" value="1" />';
		}
	}

	/**
	 * Check if emergency bypass is active via URL parameter.
	 *
	 * SECURITY: This bypass mechanism allows administrators to regain access
	 * if OIDC configuration fails. Set SECURE_OIDC_ENABLE_EMERGENCY_BYPASS
	 * to 'true', '1', 'yes', or 'on' (case-insensitive) to enable the bypass.
	 * It is disabled by default.
	 *
	 * When enabled, the ?native=1 URL parameter allows native WordPress login.
	 * Checks both GET and POST parameters to handle the case where the login
	 * form is submitted (POST) after loading the page with ?native=1 (GET).
	 *
	 * @since 0.5.0 Requires explicit opt-in via SECURE_OIDC_ENABLE_EMERGENCY_BYPASS.
	 *
	 * @return bool True if emergency bypass is enabled and parameter is present.
	 */
	private function is_emergency_bypass_active(): bool {
		// SECURITY: Emergency bypass must be explicitly enabled via environment variable.
		// Unrecognized values are treated as disabled (fail-closed) with a logged warning.
		$bypass_enabled = OIDC_Env::get_bool( 'SECURE_OIDC_ENABLE_EMERGENCY_BYPASS' );
		if ( true !== $bypass_enabled ) {
			return false;
		}

		// Emergency bypass is gated by the server-controlled env var checked above; this is a
		// read-only feature flag with no CSRF-sensitive side effect, so a WP nonce does not apply.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
		return ( isset( $_GET['native'] ) && $_GET['native'] === '1' ) ||
				( isset( $_POST['native'] ) && $_POST['native'] === '1' );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
	}

	/**
	 * Hide the native login form when OIDC-only mode is enabled.
	 *
	 * Injects CSS to hide username/password fields unless emergency bypass is active.
	 */
	public function hide_native_login_form(): void {
		$options = self::load_settings();

		if ( ! self::get_bool_setting( 'disable_native_login', $options ) ) {
			return;
		}

		if ( $this->is_emergency_bypass_active() ) {
			return;
		}

		$client_id              = self::get_setting( 'client_id', $options );
		$authorization_endpoint = self::get_setting( 'authorization_endpoint', $options );

		if ( empty( $client_id ) || empty( $authorization_endpoint ) ) {
			return;
		}

		?>
		<style type="text/css">
			/* Hide native login form fields but keep the form container */
			#loginform p:not(.oidc-button-container),
			#loginform label,
			#loginform input,
			#loginform .forgetmenot,
			#loginform .submit,
			.login form#lostpasswordform,
			.login form#registerform,
			p#nav,
			p#backtoblog {
				display: none !important;
			}

			<?php
			// Strip characters that could break out of the CSS string literal
			// or the surrounding <style> block (backslashes, quotes, newlines, '<').
			$sso_message = str_replace(
				array( '\\', '"', "'", "\r", "\n", '<' ),
				'',
				__( 'Single Sign-On authentication is required.', 'secure-oidc-login' )
			);
			?>
			/* Add message above the form */
			#loginform::before {
				content: "<?php echo $sso_message; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- sanitized above for CSS context ?>";
				display: block;
				text-align: center;
				margin-bottom: 20px;
				padding: 12px 20px;
				background: #f0f0f1;
				border-left: 4px solid #72aee6;
			}
		</style>
		<?php
	}

	/**
	 * Block native username/password authentication when OIDC-only mode is enabled.
	 *
	 * Applies to every password login, including XML-RPC, unless emergency
	 * bypass is active or OIDC is not configured. Application passwords are let
	 * through so API clients, mobile apps and Jetpack-style integrations keep
	 * working; see OIDC_Native_Login_Guard for how they are recognized.
	 *
	 * @param WP_User|WP_Error|null $user     User object or error.
	 * @param string                $username Username or email.
	 * @param string                $password Password.
	 * @return WP_User|WP_Error|null User object or error.
	 */
	public function block_native_authentication( $user, $username, $password ): WP_User|WP_Error|null {
		if ( empty( $username ) || empty( $password ) ) {
			return $user;
		}

		$options = self::load_settings();

		if ( ! self::get_bool_setting( 'disable_native_login', $options ) ) {
			return $user;
		}

		if ( $this->is_emergency_bypass_active() ) {
			return $user;
		}

		$client_id              = self::get_setting( 'client_id', $options );
		$authorization_endpoint = self::get_setting( 'authorization_endpoint', $options );

		if ( empty( $client_id ) || empty( $authorization_endpoint ) ) {
			return $user;
		}

		return $this->native_login_guard->authorize( $user );
	}

	/**
	 * Get the fixed message for an OIDC error code.
	 *
	 * SECURITY: Free-text error detail (IdP error_description, WP_Error messages)
	 * is never passed through the redirect URL — only these short codes are. This
	 * prevents attacker-crafted links from reflecting arbitrary phishing text on
	 * wp-login.php under the "SSO Error" label. Unknown codes fall back to a
	 * generic message so arbitrary values in the oidc_error URL parameter never
	 * reach the login screen.
	 *
	 * @param string $code Error code.
	 * @return string Translated, fixed error message.
	 */
	public static function get_error_message( string $code ): string {
		return match ( $code ) {
			'rate_limited' => __( 'Too many login attempts. Please try again later.', 'secure-oidc-login' ),
			'missing_state',
			'invalid_state' => __( 'Invalid or expired login session. Please try signing in again.', 'secure-oidc-login' ),
			'state_binding_failed' => __( 'Login could not be verified for this browser. Please try again.', 'secure-oidc-login' ),
			'issuer_mismatch' => __( 'Sign-in could not be completed because the identity provider response did not match the configured provider.', 'secure-oidc-login' ),
			'idp_error' => __( 'The identity provider reported an error during sign-in. Please try again.', 'secure-oidc-login' ),
			'missing_code' => __( 'Invalid authorization response. Please try signing in again.', 'secure-oidc-login' ),
			'session_expired' => __( 'Login session expired. Please try again.', 'secure-oidc-login' ),
			'token_exchange_failed' => __( 'Sign-in failed while verifying your session with the identity provider. Please try again.', 'secure-oidc-login' ),
			'token_validation_failed' => __( 'Sign-in could not be verified. Please try again.', 'secure-oidc-login' ),
			'acr_failed' => __( 'Your sign-in does not meet the required authentication assurance level. Please contact your administrator.', 'secure-oidc-login' ),
			'auth_time_failed' => __( 'Your authentication is too old. Please sign in again to continue.', 'secure-oidc-login' ),
			'userinfo_failed' => __( 'Sign-in failed while retrieving your profile. Please try again.', 'secure-oidc-login' ),
			'user_provisioning_failed' => __( 'Sign-in failed while creating or updating your account. Please contact your administrator.', 'secure-oidc-login' ),
			'token_storage_failed' => __( 'Authentication failed: Unable to securely store session tokens. Please contact your administrator.', 'secure-oidc-login' ),
			default => __( 'Sign-in failed. Please try again.', 'secure-oidc-login' ),
		};
	}

	/**
	 * Display OIDC-related error messages on the login page.
	 *
	 * Filters the login_errors to add OIDC authentication errors passed via
	 * the oidc_error URL parameter. This ensures users see meaningful error
	 * messages when authentication fails, rather than a blank page or silent failure.
	 *
	 * @param string $errors Existing error messages.
	 * @return string Updated error messages including OIDC errors.
	 */
	public function display_login_errors( $errors ): string {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only display of an error code returned in the redirect URL; no state change, so a WP nonce does not apply.
		if ( ! empty( $_GET['oidc_error'] ) ) {
			$oidc_error_code = sanitize_text_field( wp_unslash( $_GET['oidc_error'] ) );
			$errors         .= '<strong>' . esc_html__( 'SSO Error', 'secure-oidc-login' ) . ':</strong> ';
			$errors         .= esc_html( self::get_error_message( $oidc_error_code ) ) . '<br />';
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		return $errors;
	}

	/**
	 * Initiate the OIDC authorization code flow.
	 *
	 * Generates PKCE challenge, state, and nonce parameters for security,
	 * then redirects the user to the identity provider's authorization endpoint.
	 */
	public function initiate_login(): void {
		// SECURITY: Check rate limit to prevent state exhaustion attacks
		if ( $this->rate_limiter->is_rate_limited( 'login' ) ) {
			$expiry = $this->rate_limiter->get_lockout_expiry( 'login' );
			if ( false !== $expiry ) {
				$this->redirect_rate_limited( $expiry - time() );
			} else {
				$this->handle_error( 'rate_limited' );
			}
			return;
		}

		// Record this login attempt
		$this->rate_limiter->record_attempt( 'login' );

		// Read the reset generation before the settings snapshot so a login started
		// during or after a reset cannot bind to a pre-reset generation.
		$generation = OIDC_Reset_Guard::generation();
		if ( null === $generation ) {
			$this->handle_error( 'session_expired' );
			return;
		}

		$options = self::load_settings();

		// Get settings with environment variable support
		$client_id              = self::get_setting( 'client_id', $options );
		$authorization_endpoint = self::get_setting( 'authorization_endpoint', $options );

		if ( empty( $client_id ) || empty( $authorization_endpoint ) ) {
			wp_die( esc_html__( 'OIDC is not properly configured.', 'secure-oidc-login' ) );
		}

		// Get state/nonce TTL from environment or use default (5 minutes)
		// Configurable via SECURE_OIDC_STATE_TTL (60-600 seconds)
		$state_ttl = $this->get_state_ttl();

		// SECURITY: State parameter prevents CSRF attacks by linking the callback
		// to this specific authorization request. To prevent login-CSRF / forced-login
		// (session fixation), the flow is also bound to the initiating browser: a fresh
		// secret is set as an HttpOnly cookie and only its hash is stored server-side.
		// On callback the flow proceeds only if the browser presents the matching cookie,
		// so an attacker cannot trick a victim into completing the attacker's flow.
		$state         = wp_generate_password( 32, false );
		$state_binding = OIDC_State_Binding::generate();
		$this->set_state_cookie( $state_binding, $state_ttl );
		set_transient(
			'oidc_state_' . $state,
			array(
				'hash'       => OIDC_State_Binding::hash( $state_binding ),
				'generation' => $generation,
			),
			$state_ttl
		);

		// SECURITY: Nonce prevents token replay attacks. The nonce is embedded in
		// the ID token by the IdP and must match our expected value. This ensures
		// the token was issued in response to our specific authentication request.
		$nonce = wp_generate_password( 32, false );
		set_transient( 'oidc_nonce_' . $state, $nonce, $state_ttl );

		// SECURITY: PKCE (Proof Key for Code Exchange) prevents authorization code
		// interception attacks. Even if an attacker intercepts the authorization code,
		// they cannot exchange it for tokens without the code_verifier (which never
		// leaves this server). This protects public clients and adds defense-in-depth
		// for confidential clients. Per RFC 7636.
		$code_verifier = $this->generate_code_verifier();
		set_transient( 'oidc_code_verifier_' . $state, $code_verifier, $state_ttl );
		$code_challenge = $this->generate_code_challenge( $code_verifier );

		$redirect_uri = self::get_callback_url();
		$scope        = self::get_setting( 'scope', $options );
		if ( empty( $scope ) ) {
			$scope = 'openid email profile';
		}

		$acr_values = self::get_setting( 'acr_values', $options );

		$auth_params = array(
			'response_type'         => 'code',
			'client_id'             => $client_id,
			'redirect_uri'          => $redirect_uri,
			'scope'                 => $scope,
			'state'                 => $state,
			'nonce'                 => $nonce,
			'code_challenge'        => $code_challenge,
			'code_challenge_method' => 'S256',
		);

		if ( ! empty( $acr_values ) ) {
			$auth_params['acr_values'] = $acr_values;
		}

		// max_age: maximum elapsed time since the user last authenticated at the
		// IdP (OIDC Core 3.1.2.1). The matching auth_time claim is enforced on the
		// callback via OIDC_Client::validate_auth_time().
		$max_age = (int) self::get_setting( 'max_age', $options );
		if ( $max_age > 0 ) {
			$auth_params['max_age'] = (string) $max_age;
		}

		// prompt: instructs the IdP whether to re-prompt the user (OIDC Core 3.1.2.1).
		$prompt = self::get_setting( 'prompt', $options );
		if ( ! empty( $prompt ) ) {
			$auth_params['prompt'] = $prompt;
		}

		// login_hint passthrough: lets a login link pre-fill the IdP's identifier
		// field, e.g. wp-login.php?oidc_login=1&login_hint=user@example.com.
		// A hint only affects the IdP's login UX; identity still comes from the
		// validated ID token.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Optional UX hint on the login-initiation URL; initiate_login() issues a fresh state/PKCE challenge.
		if ( ! empty( $_GET['login_hint'] ) && is_string( $_GET['login_hint'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See above.
			$login_hint = sanitize_text_field( wp_unslash( $_GET['login_hint'] ) );
			if ( '' !== $login_hint && strlen( $login_hint ) <= 255 ) {
				$auth_params['login_hint'] = $login_hint;
			}
		}

		/**
		 * Filter the authorization request parameters.
		 *
		 * Allows adding IdP-specific parameters (e.g. audience, resource, ui_locales).
		 * Security-critical parameters (response_type, client_id, redirect_uri, state,
		 * nonce, PKCE) are re-applied after the filter and cannot be overridden.
		 *
		 * @param array<string, string> $auth_params The authorization request parameters.
		 */
		$filtered_params = apply_filters( 'secure_oidc_login_auth_params', $auth_params );
		if ( is_array( $filtered_params ) ) {
			// SECURITY: Re-assert the parameters the protocol's security depends on so
			// a filter cannot weaken CSRF/replay/code-interception protections.
			$auth_params = array_merge(
				$filtered_params,
				array(
					'response_type'         => 'code',
					'client_id'             => $client_id,
					'redirect_uri'          => $redirect_uri,
					'state'                 => $state,
					'nonce'                 => $nonce,
					'code_challenge'        => $code_challenge,
					'code_challenge_method' => 'S256',
				)
			);
		}

		$auth_url = $this->build_query_url( $authorization_endpoint, $auth_params );

		wp_redirect( $auth_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Redirect to the external IdP authorization endpoint; wp_safe_redirect() would reject the off-site host.
		exit;
	}

	/**
	 * Handle the callback from the identity provider after user authentication.
	 *
	 * Validates the state parameter, exchanges the authorization code for tokens,
	 * validates the ID token, retrieves user info, and logs the user into WordPress.
	 */
	public function handle_callback(): void {
		// SECURITY: This callback arrives as a top-level redirect from the IdP, so it is
		// authenticated by the `state` parameter bound to an HttpOnly cookie (validated via
		// OIDC_State_Binding::is_valid() below), per OIDC Core 3.1.2.7 — WP nonces do not apply
		// to the IdP redirect. Disable NonceVerification for the parameter-reading block.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		// Verify state to prevent CSRF
		if ( empty( $_GET['state'] ) ) {
			$this->handle_error( 'missing_state' );
			return;
		}

		$state        = sanitize_text_field( wp_unslash( $_GET['state'] ) );
		$stored_state = get_transient( 'oidc_state_' . $state );

		if ( ! $stored_state ) {
			// Clear any stale binding cookie from this expired/unknown flow.
			$this->clear_state_cookie();
			$this->handle_error( 'invalid_state' );
			return;
		}

		// SECURITY: Confirm this callback comes from the browser that initiated the
		// flow. The state transient holds the hash of a secret that was set as an
		// HttpOnly cookie on initiation; a forwarded callback opened in any other
		// browser lacks that cookie and is rejected (login-CSRF / session fixation).
		// Read only the cookie name this request's scheme uses: HTTPS accepts solely
		// the __Host- variant, so an injected legacy-name cookie can never satisfy
		// the binding check. HTTP has no __Host- cookie by definition.
		$cookie_name  = $this->state_cookie_name();
		$state_cookie = isset( $_COOKIE[ $cookie_name ] )
			? sanitize_text_field( wp_unslash( $_COOKIE[ $cookie_name ] ) )
			: '';

		// Legacy scalar transients predate generation binding and belong to '0'.
		$stored_hash         = is_array( $stored_state ) ? ( $stored_state['hash'] ?? null ) : $stored_state;
		$expected_generation = is_array( $stored_state ) && isset( $stored_state['generation'] ) && is_string( $stored_state['generation'] )
			? $stored_state['generation']
			: '0';

		if ( ! OIDC_State_Binding::is_valid( $stored_hash, $state_cookie ) ) {
			delete_transient( 'oidc_state_' . $state );
			delete_transient( 'oidc_nonce_' . $state );
			delete_transient( 'oidc_code_verifier_' . $state );
			$this->clear_state_cookie();
			$this->handle_error( 'state_binding_failed' );
			return;
		}

		delete_transient( 'oidc_state_' . $state );
		$this->clear_state_cookie();

		// Only browser-bound callbacks may spend the shared IP's attempt budget.
		if ( $this->rate_limiter->is_rate_limited( 'callback' ) ) {
			delete_transient( 'oidc_nonce_' . $state );
			delete_transient( 'oidc_code_verifier_' . $state );

			$expiry = $this->rate_limiter->get_lockout_expiry( 'callback' );
			if ( false !== $expiry ) {
				$this->redirect_rate_limited( $expiry - time() );
			} else {
				$this->handle_error( 'rate_limited' );
			}
			return;
		}

		$this->rate_limiter->record_attempt( 'callback' );

		$options = self::load_settings();

		// SECURITY: Validate the RFC 9207 `iss` authorization response parameter before
		// processing the response. This defends against IdP mix-up attacks: a response
		// carrying a different issuer is rejected before the authorization code is used.
		// If the IdP advertised authorization_response_iss_parameter_supported during
		// discovery, the parameter is required on every response.
		// The raw (unslashed) value is compared: sanitize_text_field() strips %XX
		// sequences, which would corrupt percent-encoded issuer URLs and make valid
		// callbacks fail the strict equality check. The value is only compared,
		// never stored or output.
		$expected_issuer = self::get_setting( 'issuer', $options );
		$response_iss    = isset( $_GET['iss'] ) && is_string( $_GET['iss'] )
			? wp_unslash( $_GET['iss'] ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Strict comparison only; never persisted or output.
			: '';

		if ( '' !== $response_iss ) {
			if ( empty( $expected_issuer ) || $response_iss !== $expected_issuer ) {
				$this->handle_error( 'issuer_mismatch', sprintf( 'Response iss %s does not match configured issuer.', $response_iss ) );
				return;
			}
		} elseif ( self::requires_response_iss( $options, $expected_issuer ) ) {
			$this->handle_error( 'issuer_mismatch', 'Missing iss parameter in authorization response.' );
			return;
		}

		// Check for errors returned by the IdP
		if ( ! empty( $_GET['error'] ) ) {
			// Keep if-then for nested condition clarity
			if ( ! empty( $_GET['error_description'] ) ) {
				$error_description = sanitize_text_field( wp_unslash( $_GET['error_description'] ) );
			} else {
				$error_description = sanitize_text_field( wp_unslash( $_GET['error'] ) );
			}
			// SECURITY: The IdP-provided description is logged, never reflected on the
			// login page — it is attacker-influenceable via crafted redirect URIs.
			$this->handle_error( 'idp_error', $error_description );
			return;
		}

		if ( empty( $_GET['code'] ) ) {
			$this->handle_error( 'missing_code' );
			return;
		}

		$code          = sanitize_text_field( wp_unslash( $_GET['code'] ) );
		$code_verifier = get_transient( 'oidc_code_verifier_' . $state );
		delete_transient( 'oidc_code_verifier_' . $state );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		// get_transient() returns false when the transient expired or was evicted
		// (e.g. memcached LRU). Under strict types, passing false to exchange_code()'s
		// ?string parameter would throw an uncaught TypeError; fail gracefully instead.
		if ( ! is_string( $code_verifier ) || '' === $code_verifier ) {
			$this->handle_error( 'session_expired' );
			return;
		}

		// Exchange authorization code for access/ID tokens
		$tokens = $this->client->exchange_code( $code, $code_verifier );

		if ( is_wp_error( $tokens ) ) {
			$this->handle_error( 'token_exchange_failed', $tokens->get_error_message() );
			return;
		}

		// Retrieve nonce before validation. A missing transient must fail explicitly:
		// passing null would skip nonce validation entirely in validate_id_token(),
		// so this check keeps replay protection fail-closed.
		$nonce = get_transient( 'oidc_nonce_' . $state );
		if ( ! is_string( $nonce ) || '' === $nonce ) {
			$this->handle_error( 'session_expired' );
			return;
		}

		// Validate ID token claims (issuer, audience, expiration) and nonce
		$id_token_claims = $this->client->validate_id_token( $tokens['id_token'], $nonce, $code, $tokens['access_token'] );

		if ( is_wp_error( $id_token_claims ) ) {
			$this->handle_error( 'token_validation_failed', $id_token_claims->get_error_message() );
			return;
		}

		// Delete nonce to prevent replay attacks
		delete_transient( 'oidc_nonce_' . $state );

		// Validate ACR claim if enforcement is enabled
		$acr_result = $this->client->validate_acr_claim( $id_token_claims, $options );

		if ( is_wp_error( $acr_result ) ) {
			$this->handle_error( 'acr_failed', $acr_result->get_error_message() );
			return;
		}

		// Validate auth_time against max_age if configured (OIDC Core 3.1.3.7 step 13)
		$auth_time_result = $this->client->validate_auth_time( $id_token_claims, $options );

		if ( is_wp_error( $auth_time_result ) ) {
			$this->handle_error( 'auth_time_failed', $auth_time_result->get_error_message() );
			return;
		}

		// Fetch additional user info from userinfo endpoint
		$userinfo = $this->client->get_userinfo( $tokens['access_token'] );

		if ( is_wp_error( $userinfo ) ) {
			$this->handle_error( 'userinfo_failed', $userinfo->get_error_message() );
			return;
		}

		// Hold a reset-writer slot from before user linking until tokens, SID and the
		// auth cookie are written. Never call handle_error(), wp_login or exit while
		// holding the slot: those run only after end_write() in the finally block.
		$writer = OIDC_Reset_Guard::begin_write( $expected_generation );
		if ( null === $writer ) {
			$this->handle_error( 'session_expired' );
			return;
		}

		$login_error     = '';
		$log_context     = '';
		$new_subject_mid = null;
		try {
			// Find existing or create new WordPress user
			$user = $this->user_handler->get_or_create_user( $id_token_claims, $userinfo, $writer, $new_subject_mid );

			if ( is_wp_error( $user ) ) {
				$login_error = 'session_expired' === $user->get_error_code() ? 'session_expired' : 'user_provisioning_failed';
				$log_context = $user->get_error_message();
			} else {
				// SECURITY: Store tokens encrypted at rest to protect against database compromises.
				// JWTs contain sensitive user information and session identifiers. If the database
				// is leaked, unencrypted tokens could allow session hijacking or information disclosure.
				// We use Sodium ChaCha20-Poly1305-IETF authenticated encryption for confidentiality and integrity.
				// SECURITY: Authentication FAILS if encryption fails - we never store plaintext tokens.

				// Prepare tokens for storage - always include access_token and id_token
				$tokens_to_store = array(
					'access_token' => $tokens['access_token'],
					'id_token'     => $tokens['id_token'],
					'expires_in'   => $tokens['expires_in'] ?? 3600,
				);

				// Include refresh token if:
				// 1. Single logout is enabled (existing behavior), OR
				// 2. Auto token refresh is enabled (new M3 feature)
				if ( ! empty( $tokens['refresh_token'] ) &&
					( self::get_bool_setting( 'enable_single_logout', $options ) || self::get_bool_setting( 'enable_auto_token_refresh', $options ) ) ) {
					$tokens_to_store['refresh_token'] = $tokens['refresh_token'];
				}

				// Establish WordPress session. "Remember" controls the auth cookie lifetime:
				// enabled (default) gives WordPress's 14-day persistent cookie, disabled gives
				// a session cookie that aligns the WP session more closely with the IdP session.
				$remember = self::get_bool_setting( 'remember_user', $options, true );

				/**
				 * Filter whether the OIDC login should set a persistent ("remember me") auth cookie.
				 *
				 * @param bool                 $remember        Whether to set a persistent cookie.
				 * @param WP_User              $user            The user being logged in.
				 * @param array<string, mixed> $id_token_claims Validated ID token claims.
				 */
				$remember = (bool) apply_filters( 'secure_oidc_login_remember_user', $remember, $user, $id_token_claims );

				// Hold the per-user session claim across all credential writes and auth
				// cookie creation. It is released before handle_error() or wp_login.
				$login_error = OIDC_Reset_Guard::renew_write( $writer )
					? $this->establish_login_session( $user, $tokens_to_store, $id_token_claims, $remember, $writer )
					: 'session_expired';
				if ( 'rate_limited' === $login_error ) {
					$log_context = 'Session claim contended during sign-in.';
				}
			}

			// Undo only a subject row newly inserted by this attempt; keep prior links,
			// issuer metadata and accounts intact. Runs before end_write() releases the slot.
			if ( 'session_expired' === $login_error && null !== $new_subject_mid ) {
				OIDC_User_Index::rollback_login_row( $new_subject_mid );
			}
		} finally {
			OIDC_Reset_Guard::end_write( $writer );
		}

		if ( '' !== $login_error ) {
			$this->handle_error( $login_error, $log_context );
			return;
		}

		// Clear rate limits on successful authentication
		$this->rate_limiter->clear_limit( 'callback' );
		$this->rate_limiter->clear_limit( 'login' );

		do_action( 'wp_login', $user->user_login, $user );

		// Redirect to requested page or admin dashboard
		// Use wp_validate_redirect() to prevent open redirect vulnerabilities
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Redirect URL from OAuth callback
		$requested_redirect = ! empty( $_GET['redirect_to'] ) ? esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ) : '';
		$redirect_url       = wp_validate_redirect( $requested_redirect, admin_url() );

		// Ensure redirect URL is not empty (fallback to admin if wp_validate_redirect returns empty)
		if ( empty( $redirect_url ) ) {
			$redirect_url = admin_url();
		}

		// Use wp_redirect() since we've already validated the URL with wp_validate_redirect()
		// wp_safe_redirect() can fail in some edge cases even with valid URLs
		if ( ! wp_redirect( $redirect_url ) ) { // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- URL already constrained by wp_validate_redirect() above.
			// Fallback: If redirect fails (headers already sent), display a link
			wp_die(
				sprintf(
					/* translators: %s: URL to redirect to */
					__( 'Authentication successful. <a href="%s">Click here to continue</a>.', 'secure-oidc-login' ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Hardcoded translatable string with intentional safe markup; the dynamic URL is escaped via esc_url() below.
					esc_url( $redirect_url )
				)
			);
		}
		exit;
	}

	/**
	 * Persist OIDC credentials and set the auth cookie under the session claim.
	 *
	 * Never calls handle_error() or fires wp_login inside the lock: callers run
	 * both only after this method's finally block has released the claim.
	 *
	 * @param WP_User              $user            The user signing in.
	 * @param array<string, mixed> $tokens_to_store Tokens prepared for storage.
	 * @param array<string, mixed> $id_token_claims Validated ID token claims.
	 * @param bool                 $remember        Whether to set a persistent cookie.
	 * @param string               $writer          Live identity reset writer handle.
	 * @return string Empty string on success, or an existing login error code.
	 */
	private function establish_login_session( WP_User $user, array $tokens_to_store, array $id_token_claims, bool $remember, string $writer ): string {
		$user_id = (int) $user->ID;
		$owner   = $this->token_refresh->acquire_session_lock( $user_id );
		if ( null === $owner ) {
			return 'rate_limited';
		}

		$written  = array();
		$new_mids = array();
		try {
			if ( ! OIDC_Reset_Guard::renew_write( $writer ) ) {
				return 'session_expired';
			}
			$store_result = $this->token_manager->store_tokens( $user_id, $tokens_to_store, $written );
			if ( is_wp_error( $store_result ) ) {
				$this->rollback_login_metadata( $user_id, $written, $new_mids );
				// SECURITY: Fail authentication if encryption fails - never store plaintext tokens
				OIDC_Token_Crypto::log_error( 'Token storage failed: ' . $store_result->get_error_message() );
				return 'token_storage_failed';
			}

			if ( ! OIDC_Reset_Guard::renew_write( $writer ) ) {
				$this->rollback_login_metadata( $user_id, $written, $new_mids );
				return 'session_expired';
			}

			// Defer retiring the previous grant until the login commits. Never
			// restore a snapshot: a concurrent reset may have revoked it.
			$stale = array();
			if ( empty( $tokens_to_store['refresh_token'] ) ) {
				foreach ( array( OIDC_Token_Manager::META_REFRESH_TOKEN, OIDC_Token_Manager::META_REFRESH_TOKEN_HASH ) as $key ) {
					$stale[ $key ] = get_user_meta( $user_id, $key, true );
				}
			}

			if ( $stale && ! OIDC_Reset_Guard::renew_write( $writer ) ) {
				$this->rollback_login_metadata( $user_id, $written, $new_mids );
				return 'session_expired';
			}

			// Record the IdP session ID (sid claim) so a back-channel logout token
			// carrying only sid can be mapped back to this user.
			OIDC_Backchannel_Logout::store_session_id( $user_id, $id_token_claims, $new_mids );

			wp_set_current_user( $user_id );
			// set_current_user runs third-party hooks before cookie issuance.
			if ( ! OIDC_Reset_Guard::renew_write( $writer ) ) {
				$this->rollback_login_metadata( $user_id, $written, $new_mids );
				wp_set_current_user( 0 );
				return 'session_expired';
			}
			$issued_token = '';
			$capture      = static function ( $auth_cookie, $expire, $expiration, $cookie_user_id, $scheme, $token ) use ( $user_id, &$issued_token ): void {
				if ( (int) $cookie_user_id === $user_id ) {
					$issued_token = (string) $token;
				}
			};

			add_action( 'set_auth_cookie', $capture, 10, 6 );
			try {
				wp_set_auth_cookie( $user_id, $remember );
			} finally {
				remove_action( 'set_auth_cookie', $capture, 10 );
			}

			// wp_set_auth_cookie() runs cookie filters and session creation hooks
			// during which an identity reset may have retired this writer. Never
			// leave a freshly issued browser session behind on a lost writer, and
			// never destroy other sessions belonging to the user.
			if ( ! OIDC_Reset_Guard::renew_write( $writer ) ) {
				if ( '' !== $issued_token ) {
					WP_Session_Tokens::get_instance( $user_id )->destroy( $issued_token );
				}
				$this->rollback_login_metadata( $user_id, $written, $new_mids );
				wp_set_current_user( 0 );
				return 'session_expired';
			}
			OIDC_User_Index::commit_login( $user_id, $id_token_claims );
			foreach ( $stale as $key => $value ) {
				if ( ! empty( $value ) ) {
					delete_user_meta( $user_id, $key, $value );
				}
			}
			return '';
		} finally {
			$this->token_refresh->release_session_lock( $user_id, $owner );
		}
	}

	/**
	 * Undo only the token values and SID/index rows this attempt inserted.
	 *
	 * Matching the exact stored value leaves credentials written by a successor
	 * untouched, and deleting by meta ID leaves pre-existing or successor SIDs untouched.
	 *
	 * @param int                      $user_id   The user ID.
	 * @param array<string, string|int> $written    Receipt of metadata values written by this attempt.
	 * @param list<int>                $new_mids  Meta IDs inserted by this attempt.
	 */
	private function rollback_login_metadata( int $user_id, array $written, array $new_mids ): void {
		foreach ( $written as $meta_key => $meta_value ) {
			if ( ! empty( $meta_value ) ) {
				delete_user_meta( $user_id, (string) $meta_key, $meta_value );
			}
		}
		foreach ( $new_mids as $mid ) {
			OIDC_User_Index::rollback_login_row( $mid );
		}
	}

	/**
	 * Handle user logout, optionally performing single logout with the IdP.
	 *
	 * WordPress has already removed the browser's session when wp_logout
	 * fires. Other sessions still need the user's shared tokens for refresh.
	 *
	 * @param int|null $user_id The ID of the user logging out.
	 */
	public function handle_logout( ?int $user_id = null ): void {
		if ( null === $user_id ) {
			$user_id = get_current_user_id();
		}

		// Guard against invalid user ID
		if ( ! $user_id ) {
			return;
		}

		$options = self::load_settings();

		// Get settings with environment variable support
		$end_session_endpoint = self::get_setting( 'end_session_endpoint', $options );
		$slo_enabled          = ! empty( $end_session_endpoint ) && self::get_bool_setting( 'enable_single_logout', $options );

		// Consume any handoff from session revocation so it cannot be reused.
		$handoff_id_token = $this->revocation_id_tokens[ $user_id ] ?? '';
		unset( $this->revocation_id_tokens[ $user_id ] );

		// Bypass cached user_meta so session-token state is current before deciding
		// whether this was the last browser session.
		wp_cache_delete( $user_id, 'user_meta' );

		// Acquire the claim only when this looks like the last browser session.
		$owner = null;
		if ( empty( WP_Session_Tokens::get_instance( $user_id )->get_all() ) ) {
			$owner = $this->token_refresh->acquire_session_lock( $user_id );
		}

		$id_token = '';
		try {
			if ( $slo_enabled ) {
				// Non-mutating hint read: safe even when contended or other sessions remain.
				$id_token = $this->resolve_logout_id_token( $user_id, $handoff_id_token );
			}

			// Only clear under the claim when no session was established meanwhile.
			// Revocation already cleared shared credentials; skip redundant work.
			if ( null !== $owner && ! isset( $this->revocation_logouts[ $user_id ] )
				&& empty( WP_Session_Tokens::get_instance( $user_id )->get_all() ) ) {
				$this->token_manager->clear_tokens( $user_id );
			}
		} finally {
			if ( null !== $owner ) {
				$this->token_refresh->release_session_lock( $user_id, $owner );
			}
		}

		// Redirect to IdP logout if single logout is enabled
		if ( ! empty( $id_token ) && ! empty( $end_session_endpoint ) ) {
			$logout_params = array(
				'id_token_hint'            => $id_token,
				'post_logout_redirect_uri' => home_url(),
			);

			// Per OIDC RP-Initiated Logout 1.0 section 2, client_id lets the IdP
			// validate post_logout_redirect_uri even when it cannot use id_token_hint.
			$client_id = self::get_setting( 'client_id', $options );
			if ( ! empty( $client_id ) ) {
				$logout_params['client_id'] = $client_id;
			}

			$logout_url = $this->build_query_url( $end_session_endpoint, $logout_params );

			wp_redirect( $logout_url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Redirect to the external IdP end-session endpoint; wp_safe_redirect() would reject the off-site host.
			exit;
		}
	}

	/**
	 * Resolve the id_token_hint for RP-initiated logout from handoff or storage.
	 *
	 * @param int    $user_id         The user logging out.
	 * @param string $handoff_id_token Request-local ID token captured before revocation.
	 * @return string The hint token, or empty string when unavailable.
	 */
	private function resolve_logout_id_token( int $user_id, string $handoff_id_token ): string {
		if ( '' !== $handoff_id_token ) {
			return $handoff_id_token;
		}

		$maybe_id_token = $this->token_manager->get_id_token( $user_id );
		if ( ! is_wp_error( $maybe_id_token ) ) {
			return $maybe_id_token;
		}

		if ( 'oidc_token_not_found' !== $maybe_id_token->get_error_code() ) {
			OIDC_Token_Crypto::log_error( 'ID token retrieval failed during logout: ' . $maybe_id_token->get_error_message() );
		}
		return '';
	}

	/**
	 * Check and refresh tokens if needed for the current user.
	 *
	 * Called on init hook (priority 20) to ensure tokens are refreshed before
	 * they expire. A token that is merely inside the refresh buffer is
	 * refreshed after the response has been sent (shutdown hook), so the page
	 * render never waits on the IdP round trip; only a fully expired token is
	 * refreshed synchronously. End the current request only when the refresh
	 * handler has revoked the user's sessions, not on a temporary failure.
	 *
	 * @since 0.7.0
	 */
	public function maybe_refresh_tokens(): void {
		// Only process for logged-in users
		if ( ! is_user_logged_in() ) {
			return;
		}

		$options = self::load_settings();

		// Check if auto-refresh is enabled
		if ( ! self::get_bool_setting( 'enable_auto_token_refresh', $options ) ) {
			return;
		}

		$user_id = get_current_user_id();

		// Capture an id_token_hint only across a synchronous revocation with SLO
		// configured. The listener is removed before wp_logout() and never runs
		// during shutdown refreshes or when SLO is disabled.
		$slo_listener = null;
		if ( ! empty( self::get_setting( 'end_session_endpoint', $options ) )
			&& self::get_bool_setting( 'enable_single_logout', $options ) ) {
			$slo_listener = function ( int $hook_user_id ) use ( $user_id ): void {
				if ( $hook_user_id !== $user_id ) {
					return;
				}
				$id_token = $this->token_manager->get_id_token( $hook_user_id );
				if ( ! is_wp_error( $id_token ) && '' !== $id_token ) {
					$this->revocation_id_tokens[ $hook_user_id ] = $id_token;
				}
			};
			add_action( 'secure_oidc_before_session_revocation', $slo_listener, 10, 1 );
		}

		try {
			$result = $this->token_refresh->maybe_refresh_async( $user_id );
		} finally {
			if ( null !== $slo_listener ) {
				remove_action( 'secure_oidc_before_session_revocation', $slo_listener, 10 );
			}
		}

		// Refresh already destroyed the server-side sessions. Clear this browser's cookie too.
		if ( is_wp_error( $result ) && 'oidc_sessions_revoked' === $result->get_error_code() ) {
			$this->revocation_logouts[ $user_id ] = true;
			try {
				wp_logout();
			} finally {
				unset( $this->revocation_logouts[ $user_id ] );
			}
			wp_safe_redirect( wp_login_url() );
			exit;
		}
	}

	/**
	 * Get the OIDC callback URL for this site.
	 *
	 * @return string The callback URL to be registered with the IdP.
	 */
	public static function get_callback_url(): string {
		return add_query_arg( 'oidc_callback', '1', home_url( '/' ) );
	}

	/**
	 * The cookie name to use for the state binding on this request.
	 *
	 * HTTPS sites get the __Host- prefixed variant; HTTP dev environments keep
	 * the unprefixed name (browsers reject __Host- cookies without Secure).
	 *
	 * NOTE: This inherits is_ssl()'s reverse-proxy caveat — behind a TLS-
	 * terminating proxy, is_ssl() is only true when the proxy sets
	 * $_SERVER['HTTPS']='on' (or X-Forwarded-Proto handling is in place). A
	 * misconfigured proxy would keep the site on the unprefixed cookie name.
	 *
	 * @since 1.4.0
	 *
	 * @return string Cookie name.
	 */
	private function state_cookie_name(): string {
		return is_ssl() ? self::STATE_COOKIE_HOST : self::STATE_COOKIE;
	}

	/**
	 * Set the browser-binding cookie for the OIDC flow.
	 *
	 * SECURITY: SameSite=Lax (not Strict) is required so the cookie is sent on
	 * the IdP's top-level cross-site redirect back to the callback. HttpOnly
	 * keeps it out of JavaScript; Secure is gated on is_ssl() so HTTP dev still works.
	 * On HTTPS the __Host- prefixed name is used with Path=/ and no Domain, per
	 * the prefix requirements — see STATE_COOKIE_HOST.
	 *
	 * @since 1.4.0
	 *
	 * @param string $value The binding secret to store in the browser.
	 * @param int    $ttl   Cookie lifetime in seconds (matches the state TTL).
	 */
	private function set_state_cookie( string $value, int $ttl ): void {
		$cookie_name   = $this->state_cookie_name();
		$host_prefixed = self::STATE_COOKIE_HOST === $cookie_name;
		setcookie(
			$cookie_name,
			$value,
			array(
				'expires'  => time() + $ttl,
				// __Host- requires Path=/ and no Domain attribute.
				'path'     => $host_prefixed ? '/' : ( defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/' ),
				'domain'   => $host_prefixed ? '' : ( defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? COOKIE_DOMAIN : '' ),
				'secure'   => $host_prefixed,
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		if ( $host_prefixed ) {
			// Sweep any stale unprefixed cookie from a previous configuration so it
			// does not linger for its TTL. Emit both Secure variants: browsers treat
			// the Secure flag as part of cookie identity for deletion, so a single
			// Set-Cookie cannot clear both an HTTP-era (non-Secure) and an HTTPS-era
			// (Secure) stale cookie.
			foreach ( array( false, true ) as $stale_secure ) {
				setcookie(
					self::STATE_COOKIE,
					'',
					array(
						'expires'  => time() - 3600,
						'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
						'domain'   => ( defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ) ? COOKIE_DOMAIN : '',
						'secure'   => $stale_secure,
						'httponly' => true,
						'samesite' => 'Lax',
					)
				);
			}
		}
	}

	/**
	 * Clear the browser-binding cookie once the flow is consumed.
	 *
	 * Clears both name variants: a client may carry a stale unprefixed cookie
	 * from before an HTTP-to-HTTPS migration (or vice versa), which would
	 * otherwise linger until it expires naturally.
	 *
	 * Limitation: after an HTTPS-to-HTTP downgrade, a stale __Host- cookie cannot
	 * be cleared from HTTP responses (browsers ignore Secure cookies set in
	 * non-secure contexts); it lingers until the next HTTPS request.
	 *
	 * @since 1.4.0
	 */
	private function clear_state_cookie(): void {
		unset( $_COOKIE[ self::STATE_COOKIE ], $_COOKIE[ self::STATE_COOKIE_HOST ] );

		// Unprefixed variant: original path/domain so the browser matches and drops it.
		setcookie(
			self::STATE_COOKIE,
			'',
			array(
				'expires'  => time() - 3600,
				'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => ( defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ) ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		// __Host- variant: fixed Path=/, no Domain. Only sent over HTTPS — browsers
		// ignore Secure cookies set in non-secure contexts, so emitting it on HTTP
		// would be a useless header.
		if ( is_ssl() ) {
			setcookie(
				self::STATE_COOKIE_HOST,
				'',
				array(
					'expires'  => time() - 3600,
					'path'     => '/',
					'domain'   => '',
					'secure'   => true,
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
	}

	/**
	 * Get the TTL for state/nonce transients.
	 *
	 * Configurable via SECURE_OIDC_STATE_TTL environment variable.
	 * Default is 300 seconds (5 minutes). Valid range: 60-600 seconds.
	 *
	 * @since 1.0.0
	 *
	 * @return int TTL in seconds.
	 */
	private function get_state_ttl(): int {
		$env_value = getenv( 'SECURE_OIDC_STATE_TTL' );
		if ( false === $env_value || '' === $env_value ) {
			return 300; // Default: 5 minutes
		}

		$parsed = filter_var( $env_value, FILTER_VALIDATE_INT );
		if ( false === $parsed || $parsed < 60 || $parsed > 600 ) {
			error_log( "[Secure OIDC Login] Invalid SECURE_OIDC_STATE_TTL value: {$env_value}. Using default 300 seconds." );
			return 300;
		}

		return $parsed;
	}

	/**
	 * Append query parameters to a URL that may already contain a query string.
	 *
	 * @since 1.4.0
	 *
	 * @param string              $url    The endpoint URL.
	 * @param array<string,mixed> $params Query parameters to append.
	 * @return string The URL with parameters appended.
	 */
	private function build_query_url( string $url, array $params ): string {
		return OIDC_Url::build_query_url( $url, $params );
	}

	/**
	 * Generate a cryptographically secure PKCE code verifier.
	 *
	 * Uses base64url encoding (not standard base64) per RFC 7636 section 4.1.
	 * Base64url uses '-' and '_' instead of '+' and '/' and omits padding '='.
	 * This makes the verifier URL-safe for transmission in query parameters.
	 *
	 * @return string Base64url-encoded random string (43 characters, 256 bits of entropy).
	 */
	private function generate_code_verifier(): string {
		// Generate 32 random bytes (256 bits)
		// Base64url encode: replace +/= with -_
		return rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
	}

	/**
	 * Generate a PKCE code challenge from the verifier using SHA-256.
	 *
	 * Uses base64url encoding (not standard base64) per RFC 7636 section 4.2.
	 * The challenge is sent to the IdP during authorization, while the verifier
	 * is kept secret and sent during token exchange to prove we initiated the request.
	 *
	 * @param string $verifier The code verifier.
	 * @return string Base64url-encoded SHA-256 hash of the verifier (43 characters).
	 */
	private function generate_code_challenge( $verifier ): string {
		// SHA-256 hash the verifier (returns 32 bytes when $binary = true)
		// Base64url encode: replace +/= with -_
		return rtrim( strtr( base64_encode( hash( 'sha256', $verifier, true ) ), '+/', '-_' ), '=' );
	}

	/**
	 * Redirect to login page with the rate-limited error code.
	 *
	 * @param int $wait_time Seconds remaining in the lockout window.
	 */
	private function redirect_rate_limited( int $wait_time ): void {
		// Log-only context; no i18n needed for operator logs.
		$this->handle_error( 'rate_limited', sprintf( 'Rate limited for %d more seconds.', $wait_time ) );
	}

	/**
	 * Redirect to login page with an OIDC error code.
	 *
	 * SECURITY: Only short error codes travel through the redirect URL; they are
	 * mapped to fixed messages by display_login_errors(). Dynamic detail (IdP
	 * error_description, WP_Error messages) is logged server-side instead, so an
	 * attacker cannot reflect arbitrary text on the login page via crafted links.
	 *
	 * @param string $code        Error code mapped by get_error_message().
	 * @param string $log_context Optional dynamic detail for the server error log.
	 */
	private function handle_error( string $code, string $log_context = '' ): void {
		if ( '' !== $log_context ) {
			// SECURITY: Neutralize CR/LF so attacker-controlled context (e.g. the iss
			// query parameter) cannot forge additional log lines.
			$log_context = str_replace(
				array( "\r", "\n" ),
				array( '\r', '\n' ),
				$log_context
			);
			error_log( sprintf( '[Secure OIDC Login] Sign-in error [%s]: %s', $code, $log_context ) );
		}

		$login_url = wp_login_url();
		$login_url = add_query_arg( 'oidc_error', rawurlencode( $code ), $login_url );

		// Use wp_redirect() instead of wp_safe_redirect() since wp_login_url() is always safe
		if ( ! wp_redirect( $login_url ) ) { // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Target is wp_login_url() (always same-site); see note above on wp_safe_redirect() edge cases.
			// Fallback: If redirect fails (headers already sent), display error with link
			wp_die(
				sprintf(
					/* translators: 1: Error message, 2: Login URL */
					__( '<strong>Authentication Error:</strong> %1$s<br><br><a href="%2$s">Return to login page</a>', 'secure-oidc-login' ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Hardcoded translatable string with intentional safe markup; the dynamic args are escaped via esc_html()/esc_url() below.
					esc_html( self::get_error_message( $code ) ),
					esc_url( $login_url )
				)
			);
		}
		exit;
	}

	/**
	 * Plugin activation hook. Sets up default options.
	 */
	public function activate(): void {
		$default_options = array(
			'client_id'                             => '',
			'client_secret'                         => '',
			'authorization_endpoint'                => '',
			'token_endpoint'                        => '',
			'userinfo_endpoint'                     => '',
			'end_session_endpoint'                  => '',
			'jwks_uri'                              => '',
			'issuer'                                => '',
			'scope'                                 => 'openid email profile',
			'acr_values'                            => '',
			'enforce_acr'                           => false,
			'max_age'                               => 0,
			'prompt'                                => '',
			'enable_backchannel_logout'             => false,
			'login_button_text'                     => 'Login with SSO',
			'enable_single_logout'                  => false,
			'disable_native_login'                  => false,
			'remember_user'                         => true,
			'authorization_response_iss_parameter_supported' => false,
			'enable_auto_token_refresh'             => false,
			'token_refresh_buffer'                  => 300,
			'enforce_refresh_token_rotation'        => false,
			'create_users'                          => true,
			'require_verified_email'                => true,
			'default_role'                          => 'subscriber',
			'username_claim'                        => 'preferred_username',
			'email_claim'                           => 'email',
			'first_name_claim'                      => 'given_name',
			'last_name_claim'                       => 'family_name',
			'allowed_email_domains'                 => '',
			'id_token_signing_alg_values_supported' => array(),
		);

		if ( ! get_option( 'secure_oidc_login_settings' ) ) {
			add_option( 'secure_oidc_login_settings', $default_options );
		}
	}
}

// Initialize the plugin
Secure_OIDC_Login::get_instance();
