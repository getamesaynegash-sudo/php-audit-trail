<?php

require __DIR__ . '/../vendor/autoload.php';

use Getamesay\AuditTrail\AuditLogger;
use Getamesay\AuditTrail\AuditReader;

$pdo = new PDO(
    'mysql:host=127.0.0.1;dbname=audit_demo;charset=utf8mb4',
    'root',
    '',
    [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]
);

$logger = new AuditLogger($pdo);

// Example: record a change to an employee record.
$logId = $logger->log(
    event: 'employee.updated',
    description: 'Employee profile updated',
    actorId: 'user-42',
    subjectType: 'employee',
    subjectId: 'employee-108',
    oldValues: ['department' => 'Finance', 'status' => 'Active'],
    newValues: ['department' => 'Operations', 'status' => 'Active'],
    metadata: ['source' => 'admin-panel']
);

echo "Created audit event #{$logId}" . PHP_EOL;

$reader = new AuditReader($pdo);
$events = $reader->search(['actor_id' => 'user-42'], limit: 20);

print_r($events);
