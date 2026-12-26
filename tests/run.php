<?php

declare(strict_types=1);

require __DIR__ . '/../src/AuditLogger.php';
require __DIR__ . '/../src/AuditReader.php';

use Getamesay\AuditTrail\AuditLogger;
use Getamesay\AuditTrail\AuditReader;

$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$pdo->exec('
    CREATE TABLE audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event TEXT NOT NULL,
        description TEXT NULL,
        actor_id TEXT NULL,
        subject_type TEXT NULL,
        subject_id TEXT NULL,
        old_values TEXT NULL,
        new_values TEXT NULL,
        ip_address TEXT NULL,
        user_agent TEXT NULL,
        request_id TEXT NULL,
        metadata TEXT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
');

$passed = 0;

$check = static function (
    bool $condition,
    string $message
): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};

$expectException = static function (
    callable $callback,
    string $exceptionClass
): void {
    try {
        $callback();
    } catch (Throwable $exception) {
        if ($exception instanceof $exceptionClass) {
            return;
        }

        throw new RuntimeException(
            'Expected ' . $exceptionClass .
            ', received ' . get_class($exception)
        );
    }

    throw new RuntimeException(
        'Expected exception was not thrown: ' . $exceptionClass
    );
};

$tests = [];

/*
|--------------------------------------------------------------------------
| Test 1: Basic audit logging
|--------------------------------------------------------------------------
*/
$tests['Basic audit logging'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $id = $logger->log(
        event: ' test.created ',
        description: 'Test event',
        actorId: 'tester',
        subjectType: 'document',
        subjectId: 'DOC-001'
    );

    $row = $pdo->query(
        'SELECT * FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $check($id === 1, 'First audit ID should be 1.');
    $check($row['event'] === 'test.created', 'Event should be trimmed.');
    $check($row['actor_id'] === 'tester', 'Actor ID was not stored.');
    $check($row['subject_type'] === 'document', 'Subject type was not stored.');
    $check($row['subject_id'] === 'DOC-001', 'Subject ID was not stored.');
};

/*
|--------------------------------------------------------------------------
| Test 2: Default sensitive-key redaction
|--------------------------------------------------------------------------
*/
$tests['Default sensitive-key redaction'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $id = $logger->log(
        event: 'security.redaction',
        oldValues: [
            'password' => 'secret123',
            'token' => 'abc123',
            'status' => 'active',
        ]
    );

    $row = $pdo->query(
        'SELECT old_values FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $values = json_decode($row['old_values'], true);

    $check($values['password'] === '[REDACTED]', 'Password was not redacted.');
    $check($values['token'] === '[REDACTED]', 'Token was not redacted.');
    $check($values['status'] === 'active', 'Normal values should be preserved.');
};

/*
|--------------------------------------------------------------------------
| Test 3: Recursive redaction
|--------------------------------------------------------------------------
*/
$tests['Nested sensitive-data redaction'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $id = $logger->log(
        event: 'security.nested',
        newValues: [
            'user' => [
                'name' => 'John',
                'password' => 'hidden',
                'credentials' => [
                    'api_key' => 'private-key',
                ],
            ],
        ]
    );

    $row = $pdo->query(
        'SELECT new_values FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $values = json_decode($row['new_values'], true);

    $check(
        $values['user']['password'] === '[REDACTED]',
        'Nested password was not redacted.'
    );

    $check(
        $values['user']['credentials']['api_key'] === '[REDACTED]',
        'Deeply nested API key was not redacted.'
    );

    $check(
        $values['user']['name'] === 'John',
        'Non-sensitive nested data should be preserved.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 4: Custom redaction keys
|--------------------------------------------------------------------------
*/
$tests['Custom redaction keys'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo, [
        'redact_keys' => ['private_code'],
    ]);

    $id = $logger->log(
        event: 'security.custom',
        newValues: [
            'private_code' => 'ABC-123',
            'department' => 'Finance',
        ]
    );

    $row = $pdo->query(
        'SELECT new_values FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $values = json_decode($row['new_values'], true);

    $check(
        $values['private_code'] === '[REDACTED]',
        'Custom sensitive key was not redacted.'
    );

    $check(
        $values['department'] === 'Finance',
        'Unrelated data should be preserved.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 5: Empty arrays are stored as NULL
|--------------------------------------------------------------------------
*/
$tests['Empty arrays stored as NULL'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $id = $logger->log(event: 'test.empty');

    $row = $pdo->query(
        'SELECT old_values, new_values, metadata
         FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $check($row['old_values'] === null, 'Empty old_values should be NULL.');
    $check($row['new_values'] === null, 'Empty new_values should be NULL.');
    $check($row['metadata'] === null, 'Empty metadata should be NULL.');
};

/*
|--------------------------------------------------------------------------
| Test 6: Request ID and metadata
|--------------------------------------------------------------------------
*/
$tests['Request ID and metadata storage'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $id = $logger->log(
        event: 'request.completed',
        requestId: 'request-123',
        metadata: ['module' => 'authentication']
    );

    $row = $pdo->query(
        'SELECT request_id, metadata FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $metadata = json_decode($row['metadata'], true);

    $check($row['request_id'] === 'request-123', 'Request ID was not stored.');
    $check(
        $metadata['module'] === 'authentication',
        'Metadata was not stored correctly.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 7: Empty event validation
|--------------------------------------------------------------------------
*/
$tests['Empty event validation'] = static function () use ($pdo, $expectException): void {
    $logger = new AuditLogger($pdo);

    $expectException(
        static fn() => $logger->log(event: '   '),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 8: Maximum event length validation
|--------------------------------------------------------------------------
*/
$tests['Event maximum length validation'] = static function () use ($pdo, $expectException): void {
    $logger = new AuditLogger($pdo);

    $expectException(
        static fn() => $logger->log(event: str_repeat('A', 101)),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 9: Valid client IP capture
|--------------------------------------------------------------------------
*/
$tests['Valid client IP capture'] = static function () use ($pdo, $check): void {
    $_SERVER['REMOTE_ADDR'] = '192.168.1.100';

    $logger = new AuditLogger($pdo);

    $id = $logger->log(event: 'network.valid_ip');

    $row = $pdo->query(
        'SELECT ip_address FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $check(
        $row['ip_address'] === '192.168.1.100',
        'Valid client IP was not captured.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 10: Invalid client IP handling
|--------------------------------------------------------------------------
*/
$tests['Invalid client IP handling'] = static function () use ($pdo, $check): void {
    $_SERVER['REMOTE_ADDR'] = 'not-an-ip-address';

    $logger = new AuditLogger($pdo);

    $id = $logger->log(event: 'network.invalid_ip');

    $row = $pdo->query(
        'SELECT ip_address FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $check(
        $row['ip_address'] === null,
        'Invalid client IP should be stored as NULL.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 11: User-agent length limitation
|--------------------------------------------------------------------------
*/
$tests['User-agent truncation'] = static function () use ($pdo, $check): void {
    $_SERVER['HTTP_USER_AGENT'] = str_repeat('A', 600);

    $logger = new AuditLogger($pdo);

    $id = $logger->log(event: 'browser.user_agent');

    $row = $pdo->query(
        'SELECT user_agent FROM audit_logs WHERE id = ' . (int) $id
    )->fetch(PDO::FETCH_ASSOC);

    $check(
        mb_strlen($row['user_agent']) === 500,
        'User-agent should be limited to 500 characters.'
    );

    unset($_SERVER['HTTP_USER_AGENT']);
};

/*
|--------------------------------------------------------------------------
| Test 12: Audit reader filters
|--------------------------------------------------------------------------
*/
$tests['Audit reader filters'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $logger->log(
        event: 'reader.match',
        actorId: 'user-100',
        subjectType: 'invoice'
    );

    $logger->log(
        event: 'reader.other',
        actorId: 'user-200',
        subjectType: 'invoice'
    );

    $reader = new AuditReader($pdo);

    $results = $reader->search([
        'event' => 'reader.match',
        'actor_id' => 'user-100',
        'subject_type' => 'invoice',
    ]);

    $check(count($results) === 1, 'Reader should return one matching record.');
    $check(
        $results[0]['event'] === 'reader.match',
        'Reader returned an incorrect event.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 13: Audit reader pagination
|--------------------------------------------------------------------------
*/
$tests['Audit reader pagination'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $logger->log(event: 'pagination.test', actorId: 'page-1');
    $logger->log(event: 'pagination.test', actorId: 'page-2');
    $logger->log(event: 'pagination.test', actorId: 'page-3');

    $reader = new AuditReader($pdo);

    $results = $reader->search(
        ['event' => 'pagination.test'],
        limit: 2,
        offset: 1
    );

    $check(count($results) === 2, 'Pagination should return two records.');
    $check(
        $results[0]['actor_id'] === 'page-2',
        'Pagination returned an unexpected first record.'
    );
    $check(
        $results[1]['actor_id'] === 'page-1',
        'Pagination returned an unexpected second record.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 14: Audit reader invalid filters
|--------------------------------------------------------------------------
*/
$tests['Audit reader invalid filters'] = static function () use ($pdo, $expectException): void {
    $reader = new AuditReader($pdo);

    $expectException(
        static fn() => $reader->search(['unknown_field' => 'value']),
        InvalidArgumentException::class
    );

    $expectException(
        static fn() => $reader->search(['event' => ['invalid']]),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Run all tests
|--------------------------------------------------------------------------
*/
/*
|--------------------------------------------------------------------------
| Test 15: Valid date range and full-day filtering
|--------------------------------------------------------------------------
*/
$tests['Valid date range and full-day filtering'] = static function () use ($pdo, $check): void {
    $stmt = $pdo->prepare(
        'INSERT INTO audit_logs (event, created_at)
         VALUES (:event, :created_at)'
    );

    $stmt->execute([
        ':event' => 'date.full_day',
        ':created_at' => '2026-12-25 12:30:00',
    ]);

    $reader = new AuditReader($pdo);

    $results = $reader->search([
        'event' => 'date.full_day',
        'from' => '2026-12-25',
        'to' => '2026-12-25',
    ]);

    $check(count($results) === 1, 'Date-only filters should include the entire day.');
};

/*
|--------------------------------------------------------------------------
| Test 16: Invalid calendar date
|--------------------------------------------------------------------------
*/
$tests['Invalid calendar date rejection'] = static function () use ($pdo, $expectException): void {
    $reader = new AuditReader($pdo);

    $expectException(
        static fn() => $reader->search(['from' => '2026-02-30']),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 17: Invalid date-time
|--------------------------------------------------------------------------
*/
$tests['Invalid date-time rejection'] = static function () use ($pdo, $expectException): void {
    $reader = new AuditReader($pdo);

    $expectException(
        static fn() => $reader->search(['from' => '2026-12-25 25:61:00']),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 18: Invalid date range
|--------------------------------------------------------------------------
*/
$tests['Invalid date range rejection'] = static function () use ($pdo, $expectException): void {
    $reader = new AuditReader($pdo);

    $expectException(
        static fn() => $reader->search([
            'from' => '2026-12-26',
            'to' => '2026-12-25',
        ]),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 19: Unsupported date format
|--------------------------------------------------------------------------
*/
$tests['Unsupported date format rejection'] = static function () use ($pdo, $expectException): void {
    $reader = new AuditReader($pdo);

    $expectException(
        static fn() => $reader->search(['from' => '25/12/2026']),
        InvalidArgumentException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 20: Case-insensitive default redaction
|--------------------------------------------------------------------------
*/
$tests['Case-insensitive default redaction'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $id = $logger->log(
        'security.case_test',
        null,
        null,
        null,
        null,
        [],
        [
            'Password' => 'secret1',
            'TOKEN' => 'secret2',
            'username' => 'john',
        ]
    );

    $stmt = $pdo->prepare('SELECT new_values FROM audit_logs WHERE id = ?');
    $stmt->execute([$id]);

    $data = json_decode($stmt->fetchColumn(), true);

    $check($data['Password'] === '[REDACTED]', 'Capitalized password should be redacted.');
    $check($data['TOKEN'] === '[REDACTED]', 'Uppercase token should be redacted.');
    $check($data['username'] === 'john', 'Normal values should remain unchanged.');
};

/*
|--------------------------------------------------------------------------
| Test 21: Case-insensitive custom redaction
|--------------------------------------------------------------------------
*/
$tests['Case-insensitive custom redaction'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo, [
        'redact_keys' => ['private_note'],
    ]);

    $id = $logger->log(
        'security.custom_case_test',
        null,
        null,
        null,
        null,
        [],
        [
            'PRIVATE_NOTE' => 'confidential',
            'name' => 'John',
        ]
    );

    $stmt = $pdo->prepare('SELECT new_values FROM audit_logs WHERE id = ?');
    $stmt->execute([$id]);

    $data = json_decode($stmt->fetchColumn(), true);

    $check($data['PRIVATE_NOTE'] === '[REDACTED]', 'Uppercase custom key should be redacted.');
    $check($data['name'] === 'John', 'Normal values should remain unchanged.');
};


/*
|--------------------------------------------------------------------------
| Test 22: Nested object sensitive-data redaction
|--------------------------------------------------------------------------
*/
$tests['Nested object sensitive-data redaction'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $profile = new stdClass();
    $profile->name = 'John';
    $profile->Password = 'TEST_PASSWORD_123';

    $profile->credentials = new stdClass();
    $profile->credentials->access_token = 'TEST_TOKEN_456';

    $id = $logger->log(
        event: 'security.object_redaction',
        newValues: [
            'user' => $profile,
            'items' => [
                (object) [
                    'description' => 'Sample item',
                    'secret' => 'TEST_SECRET_789',
                ],
            ],
        ]
    );

    $stmt = $pdo->prepare('SELECT new_values FROM audit_logs WHERE id = ?');
    $stmt->execute([$id]);

    $data = json_decode($stmt->fetchColumn(), true);

    $check(
        $data['user']['Password'] === '[REDACTED]',
        'Sensitive property on nested object was not redacted.'
    );

    $check(
        $data['user']['credentials']['access_token'] === '[REDACTED]',
        'Sensitive property on deeply nested object was not redacted.'
    );

    $check(
        $data['items'][0]['secret'] === '[REDACTED]',
        'Sensitive property on object inside an array was not redacted.'
    );

    $check(
        $data['user']['name'] === 'John'
        && $data['items'][0]['description'] === 'Sample item',
        'Non-sensitive object properties should be preserved.'
    );

    $check(
        $profile->Password === 'TEST_PASSWORD_123',
        'Redaction must not modify the original object.'
    );
};

/*
|--------------------------------------------------------------------------
| Test 23: Custom redaction keys inside objects
|--------------------------------------------------------------------------
*/
$tests['Custom redaction keys inside objects'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo, [
        'redact_keys' => ['private_note'],
    ]);

    $details = (object) [
        'PRIVATE_NOTE' => 'TEST_PRIVATE_NOTE',
        'department' => 'Finance',
    ];

    $id = $logger->log(
        event: 'security.object_custom_redaction',
        newValues: [
            'details' => $details,
        ]
    );

    $stmt = $pdo->prepare('SELECT new_values FROM audit_logs WHERE id = ?');
    $stmt->execute([$id]);

    $data = json_decode($stmt->fetchColumn(), true);

    $check(
        $data['details']['PRIVATE_NOTE'] === '[REDACTED]',
        'Custom sensitive property inside an object was not redacted.'
    );

    $check(
        $data['details']['department'] === 'Finance',
        'Non-sensitive object property should be preserved.'
    );
};


/*
|--------------------------------------------------------------------------
| Test 24: Cyclic array references rejected safely
|--------------------------------------------------------------------------
*/
$tests['Cyclic array references rejected safely'] = static function () use ($pdo, $expectException): void {
    $logger = new AuditLogger($pdo);

    $recursive = [];
    $recursive['self'] = &$recursive;

    $expectException(
        static fn() => $logger->log(
            event: 'security.cyclic_array',
            newValues: ['data' => $recursive]
        ),
        InvalidArgumentException::class
    );
};


/*
|--------------------------------------------------------------------------
| Test 25: Logger database failures
|--------------------------------------------------------------------------
*/
$tests['Logger database failures throw PDOException'] = static function () use ($expectException): void {
    $brokenPdo = new PDO('sqlite::memory:');
    $brokenPdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);

    $logger = new AuditLogger($brokenPdo);

    $expectException(
        static fn() => $logger->log(event: 'database.failure'),
        PDOException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 26: Reader database failures
|--------------------------------------------------------------------------
*/
$tests['Reader database failures throw PDOException'] = static function () use ($expectException): void {
    $brokenPdo = new PDO('sqlite::memory:');
    $brokenPdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);

    $reader = new AuditReader($brokenPdo);

    $expectException(
        static fn() => $reader->search(),
        PDOException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 27: Invalid UTF-8 JSON encoding
|--------------------------------------------------------------------------
*/
$tests['Invalid UTF-8 data throws JsonException'] = static function () use ($pdo, $expectException): void {
    $logger = new AuditLogger($pdo);

    $expectException(
        static fn() => $logger->log(
            event: 'json.invalid_utf8',
            newValues: [
                'invalid_text' => "\xB1\x31",
            ]
        ),
        JsonException::class
    );
};

/*
|--------------------------------------------------------------------------
| Test 28: Failed JSON encoding does not insert a record
|--------------------------------------------------------------------------
*/
$tests['Failed JSON encoding does not insert an audit record'] = static function () use ($pdo, $check): void {
    $logger = new AuditLogger($pdo);

    $before = (int) $pdo->query(
        'SELECT COUNT(*) FROM audit_logs'
    )->fetchColumn();

    try {
        $logger->log(
            event: 'json.failed_insert',
            newValues: [
                'invalid_text' => "\xB1\x31",
            ]
        );

        throw new RuntimeException(
            'Expected JSON encoding to fail.'
        );
    } catch (JsonException) {
        // Expected: encoding failed before the database insert.
    }

    $after = (int) $pdo->query(
        'SELECT COUNT(*) FROM audit_logs'
    )->fetchColumn();

    $check(
        $before === $after,
        'A record was inserted despite JSON encoding failure.'
    );
};

foreach ($tests as $name => $test) {
    try {
        $test();
        $passed++;

        echo "[PASS] {$name}" . PHP_EOL;
    } catch (Throwable $exception) {
        echo "[FAIL] {$name}" . PHP_EOL;
        echo $exception->getMessage() . PHP_EOL;

        exit(1);
    }
}

echo PHP_EOL;
echo "All {$passed} audit tests passed." . PHP_EOL;
