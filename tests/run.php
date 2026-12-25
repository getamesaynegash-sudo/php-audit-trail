<?php

declare(strict_types=1);

require __DIR__ . '/../src/AuditLogger.php';
require __DIR__ . '/../src/AuditReader.php';

use Getamesay\AuditTrail\AuditLogger;

$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL, description TEXT NULL, actor_id TEXT NULL,
    subject_type TEXT NULL, subject_id TEXT NULL, old_values TEXT NULL,
    new_values TEXT NULL, ip_address TEXT NULL, user_agent TEXT NULL,
    request_id TEXT NULL, metadata TEXT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
)');

$logger = new AuditLogger($pdo);
$id = $logger->log(
    event: 'test.created',
    description: 'Test event',
    actorId: 'tester',
    oldValues: ['password' => 'do-not-store', 'status' => 'old'],
    newValues: ['status' => 'new']
);

$row = $pdo->query('SELECT * FROM audit_logs WHERE id = ' . $id)->fetch(PDO::FETCH_ASSOC);
$new = json_decode($row['new_values'], true);
$old = json_decode($row['old_values'], true);

if ($id !== 1 || $row['event'] !== 'test.created') {
    throw new RuntimeException('Basic audit logging test failed.');
}
if (($old['password'] ?? null) !== '[REDACTED]' || ($new['status'] ?? null) !== 'new') {
    throw new RuntimeException('Redaction test failed.');
}

echo "All basic tests passed." . PHP_EOL;
