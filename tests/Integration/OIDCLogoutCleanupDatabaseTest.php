<?php
/**
 * Exercise the deferred logout DELETE against a real InnoDB database.
 *
 * @package SecureOIDCLogin\Tests\Integration
 */

declare(strict_types=1);

namespace SecureOIDCLogin\Tests\Integration;

use OIDC_Token_Manager;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OIDCLogoutCleanupDatabaseTest extends TestCase
{
    private const ACCESS = OIDC_Token_Manager::META_ACCESS_TOKEN;
    private const REFRESH = OIDC_Token_Manager::META_REFRESH_TOKEN;
    private const LOCK_KEY = 'oidc_refresh_lock_42';
    private const OWNER = 'fixture:session';

    private PDO $database;
    private \wpdb $adapter;
    private mixed $previousDatabase;

    protected function setUp(): void
    {
        $port = getenv('OIDC_TEST_DB_PORT');
        self::assertNotFalse($port, 'Set OIDC_TEST_DB_PORT to a disposable MariaDB instance.');
        $this->database = new PDO("mysql:host=127.0.0.1;port=$port;dbname=oidc_test", 'oidc_test', 'oidc_test');
        // Singleton core metadata API stubs remain in the unit bootstrap; run
        // the production SQL itself on MariaDB rather than simulating its joins.
        $this->adapter = new class($this->database) extends \wpdb {
            public function __construct(private readonly PDO $database)
            {
                $prefix = 'oidc_' . bin2hex(random_bytes(6));
                $this->options = $prefix . '_options';
                $this->usermeta = $prefix . '_usermeta';
            }

            public function prepare($query, ...$arguments): string
            {
                if (is_array($arguments[0])) {
                    $arguments = $arguments[0];
                }
                return vsprintf($query, array_map(
                    fn(int|string $value) => is_int($value) ? $value : $this->database->quote($value),
                    $arguments
                ));
            }

            public function get_var($query): mixed
            {
                return $this->database->query($query)->fetchColumn();
            }

            public function query($query): int|false
            {
                return $this->database->exec($query);
            }
        };
        $this->previousDatabase = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = $this->adapter;
        $this->database->exec("CREATE TABLE {$this->adapter->options} (
            option_name VARCHAR(191) PRIMARY KEY, option_value LONGTEXT NOT NULL
        ) ENGINE=InnoDB");
        $this->database->exec("CREATE TABLE {$this->adapter->usermeta} (
            umeta_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT UNSIGNED NOT NULL, meta_key VARCHAR(255), meta_value LONGTEXT,
            KEY (user_id), KEY (meta_key(191))
        ) ENGINE=InnoDB");
        $this->database->prepare("INSERT INTO {$this->adapter->options} VALUES (?, ?)")
            ->execute([self::LOCK_KEY, self::OWNER]);
        $this->insertMeta(42, self::ACCESS, 'fixture-access');
        $this->insertMeta(42, self::REFRESH, 'fixture-refresh');
        $this->insertMeta(42, 'unrelated_key', 'unrelated');
        $this->insertMeta(7, self::ACCESS, 'different-account');
    }

    protected function tearDown(): void
    {
        if (isset($this->adapter)) {
            $this->database->exec("DROP TABLE IF EXISTS {$this->adapter->usermeta}, {$this->adapter->options}");
            $GLOBALS['wpdb'] = $this->previousDatabase;
        }
    }

    public static function concurrentChanges(): array
    {
        return [
            'unchanged' => ['none', true],
            'new credentials on the existing row' => ['changed value', false],
            'new credential key' => ['added key', false],
            'a credential was already removed' => ['removed key', false],
            'another session was established' => ['added session', false],
            'the session claim was replaced' => ['replaced claim', false],
        ];
    }

    #[DataProvider('concurrentChanges')]
    public function testDeleteRequiresTheCompleteSnapshotAndCurrentClaim(string $change, bool $clear): void
    {
        $manager = new OIDC_Token_Manager();
        $snapshot = $manager->get_last_session_snapshot(42);
        self::assertNotNull($snapshot);
        $table = $this->adapter->usermeta;
        match ($change) {
            'changed value' => $this->database->prepare("UPDATE $table SET meta_value = ? WHERE user_id = 42 AND meta_key = ?")
                ->execute(['fixture-replacement', self::ACCESS]),
            'added key' => $this->insertMeta(42, OIDC_Token_Manager::META_ID_TOKEN, 'fixture-new-id'),
            'removed key' => $this->database->prepare("DELETE FROM $table WHERE user_id = 42 AND meta_key = ?")
                ->execute([self::REFRESH]),
            'added session' => $this->insertMeta(42, 'session_tokens', 'fixture-session'),
            'replaced claim' => $this->database->prepare("UPDATE {$this->adapter->options} SET option_value = ? WHERE option_name = ?")
                ->execute(['replacement:session', self::LOCK_KEY]),
            'none' => null,
        };
        $before = $this->metadata();
        $manager->clear_last_session_tokens(42, self::LOCK_KEY, self::OWNER, $snapshot);
        $unrelated = [[7, self::ACCESS, 'different-account'], [42, 'unrelated_key', 'unrelated']];
        self::assertSame($clear ? $unrelated : $before, $this->metadata());
    }

    public function testTruncatedFingerprintCannotAuthorizeCleanup(): void
    {
        $this->database->exec('SET SESSION group_concat_max_len = 64');
        self::assertNull((new OIDC_Token_Manager())->get_last_session_snapshot(42));
    }

    private function insertMeta(int $userId, string $key, string $value): void
    {
        $this->database->prepare("INSERT INTO {$this->adapter->usermeta} (user_id, meta_key, meta_value) VALUES (?, ?, ?)")
            ->execute([$userId, $key, $value]);
    }

    private function metadata(): array
    {
        return $this->database->query("SELECT user_id, meta_key, meta_value FROM {$this->adapter->usermeta}
            ORDER BY user_id, meta_key, umeta_id")->fetchAll(PDO::FETCH_NUM);
    }
}
