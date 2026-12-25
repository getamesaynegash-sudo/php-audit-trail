# PHP Audit Trail

A lightweight PHP 8.1+ audit logging library for applications using PDO and MySQL.

## Features

- Store structured audit events.
- Track actor and subject identifiers.
- Capture old/new values and optional metadata.
- Capture request IP address and user agent when available.
- Redact common secret fields before storage.
- Search events using parameterized queries.
- Composer autoloading and a dependency-free smoke test.

## Requirements

- PHP 8.1 or later
- PDO extension
- PDO MySQL driver for MySQL use
- MySQL 5.7.8+ (JSON columns) or a compatible MySQL/MariaDB version

## Installation

```bash
composer require getamesaynegash/php-audit-trail
```

Until published on Packagist, clone this repository and run:

```bash
composer install
```

## Database setup

Create a database, then run `database/migrations/001_create_audit_logs.sql`.

## Usage

```php
$pdo = new PDO(
    'mysql:host=127.0.0.1;dbname=your_database;charset=utf8mb4',
    'your_user',
    'your_password',
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
);

$logger = new \Getamesay\AuditTrail\AuditLogger($pdo);

$logger->log(
    event: 'invoice.approved',
    description: 'Invoice approved',
    actorId: 'user-12',
    subjectType: 'invoice',
    subjectId: 'INV-1001',
    oldValues: ['status' => 'Pending'],
    newValues: ['status' => 'Approved']
);
```

Search:

```php
$reader = new \Getamesay\AuditTrail\AuditReader($pdo);
$events = $reader->search(['event' => 'invoice.approved'], limit: 50);
```

## Run the smoke test

The test uses PDO SQLite, so enable `pdo_sqlite` in PHP:

```bash
php tests/run.php
```

## Security notes

- Never log passwords, authentication tokens, API keys, payment data, or other secrets.
- Redaction is a safety net, not a substitute for deciding what data should be logged.
- Restrict database access to authorized application accounts.
- Audit records should be append-only to normal application users. This starter package does not implement tamper-proof storage or retention policies.
- Validate and authorize access to audit search results in your application.
- Review privacy, retention, and data-protection requirements before production use.

## Current scope

This is an initial foundation. It does not automatically intercept every SQL query or capture all database changes. Applications explicitly call `AuditLogger::log()` when meaningful events occur.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
