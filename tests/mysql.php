<?php

declare(strict_types=1);

require __DIR__ . '/../src/AuditLogger.php';
require __DIR__ . '/../src/AuditReader.php';

use Getamesay\AuditTrail\AuditLogger;
use Getamesay\AuditTrail\AuditReader;

$host = getenv('AUDIT_DB_HOST') ?: 'localhost';
$database = getenv('AUDIT_DB_NAME') ?: '';
$username = getenv('AUDIT_DB_USER') ?: '';
$password = getenv('AUDIT_DB_PASS');

if ($database === '' || $username === '' || $password === false) {
    fwrite(STDERR, "Missing database environment variables.\n");
    exit(1);
}

if (!preg_match('/^[A-Za-z0-9_]+_test$/i', $database)) {
    fwrite(STDERR, "Safety stop: database name must end in _test.\n");
    exit(1);
}

if (!in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
    fwrite(STDERR, "Safety stop: integration tests may only use a local database host.\n");
    exit(1);
}

try {
    $pdo = new PDO(
        "mysql:host={$host};dbname={$database};charset=utf8mb4",
        $username,
        $password,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]
    );

    $migration = file_get_contents(
        __DIR__ . '/../database/migrations/001_create_audit_logs.sql'
    );

    if ($migration === false) {
        throw new RuntimeException('Could not read database migration.');
    }

    $pdo->exec($migration);

    $passed = 0;

    $check = static function (bool $condition, string $message): void {
        if (!$condition) {
            throw new RuntimeException($message);
        }
    };

    $test = static function (string $name, callable $callback) use (&$passed): void {
        $callback();
        $passed++;
        echo "[PASS] {$name}" . PHP_EOL;
    };

    $logger = new AuditLogger($pdo);
    $reader = new AuditReader($pdo);
    $unique = bin2hex(random_bytes(6));

    $test('MySQL connection and migration', static function () use ($pdo, $check): void {
        $statement = $pdo->query("SHOW TABLES LIKE 'audit_logs'");
        $check($statement->fetchColumn() !== false, 'audit_logs table was not created.');
    });

    $test('Audit event insertion and retrieval', static function () use ($logger, $reader, $unique, $check): void {
        $event = 'mysql.integration.' . $unique;

        $id = $logger->log(
            $event,
            'MySQL integration test',
            'integration-user',
            'test-record',
            $unique
        );

        $results = $reader->search(['event' => $event]);

        $check($id > 0, 'Logger did not return a valid ID.');
        $check(count($results) === 1, 'Expected exactly one matching record.');
        $check((int) $results[0]['id'] === $id, 'Retrieved record ID does not match.');
    });

    $test('Case-insensitive sensitive-data redaction', static function () use ($pdo, $logger, $unique, $check): void {
        $event = 'mysql.redaction.' . $unique;

        $id = $logger->log(
            $event,
            null,
            null,
            null,
            null,
            [],
            [
                'Password' => 'must-not-be-stored',
                'TOKEN' => 'must-not-be-stored-either',
                'display_name' => 'Integration Test',
            ]
        );

        $statement = $pdo->prepare(
            'SELECT new_values FROM audit_logs WHERE id = :id'
        );
        $statement->execute([':id' => $id]);

        $values = json_decode(
            (string) $statement->fetchColumn(),
            true,
            512,
            JSON_THROW_ON_ERROR
        );

        $check($values['Password'] === '[REDACTED]', 'Password was not redacted.');
        $check($values['TOKEN'] === '[REDACTED]', 'Token was not redacted.');
        $check($values['display_name'] === 'Integration Test', 'Normal value was changed.');
    });

    $test('Date filtering', static function () use ($pdo, $reader, $unique, $check): void {
        $event = 'mysql.date.' . $unique;
        $today = date('Y-m-d');

        $statement = $pdo->prepare(
            'INSERT INTO audit_logs (event, created_at)
             VALUES (:event, :created_at)'
        );

        $statement->execute([
            ':event' => $event,
            ':created_at' => $today . ' 12:00:00',
        ]);

        $results = $reader->search([
            'event' => $event,
            'from' => $today,
            'to' => $today,
        ]);

        $check(count($results) === 1, 'Date-only filters did not include today\'s record.');
    });

    echo PHP_EOL . "All {$passed} MySQL integration tests passed." . PHP_EOL;

} catch (Throwable $exception) {
    fwrite(STDERR, '[FAIL] ' . $exception->getMessage() . PHP_EOL);
    exit(1);
}
