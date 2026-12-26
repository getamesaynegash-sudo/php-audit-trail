<?php

declare(strict_types=1);

namespace Getamesay\AuditTrail;

use JsonException;
use PDO;
use ReflectionReference;
use InvalidArgumentException;
use SplObjectStorage;
use stdClass;

final class AuditLogger
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly array $options = []
    ) {
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
    }

    /**
     * Record an audit event.
     *
     * Do not pass passwords, tokens, secrets, or other sensitive
     * values in old/new values or metadata.
     *
     * @throws JsonException
     */
    public function log(
        string $event,
        ?string $description = null,
        ?string $actorId = null,
        ?string $subjectType = null,
        ?string $subjectId = null,
        array $oldValues = [],
        array $newValues = [],
        array $metadata = [],
        ?string $requestId = null
    ): int {
        $event = trim($event);

        if ($event === '' || mb_strlen($event) > 100) {
            throw new InvalidArgumentException(
                'Event must contain 1–100 characters.'
            );
        }

        $ip = $this->clientIp();
        $userAgent = $this->userAgent();

        $sql = 'INSERT INTO audit_logs
            (event, description, actor_id, subject_type, subject_id,
             old_values, new_values, ip_address, user_agent, request_id, metadata)
            VALUES
            (:event, :description, :actor_id, :subject_type, :subject_id,
             :old_values, :new_values, :ip_address, :user_agent, :request_id, :metadata)';

        $stmt = $this->pdo->prepare($sql);

        $stmt->execute([
            ':event' => $event,
            ':description' => $description,
            ':actor_id' => $actorId,
            ':subject_type' => $subjectType,
            ':subject_id' => $subjectId,
            ':old_values' => $this->jsonOrNull($this->redact($oldValues)),
            ':new_values' => $this->jsonOrNull($this->redact($newValues)),
            ':ip_address' => $ip,
            ':user_agent' => $userAgent,
            ':request_id' => $requestId,
            ':metadata' => $this->jsonOrNull($this->redact($metadata)),
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    private function jsonOrNull(array $value): ?string
    {
        return $value === []
            ? null
            : json_encode(
                $value,
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE
            );
    }

    /**
     * Redact configured sensitive keys recursively.
     *
     * Supports arrays and objects with public properties.
     * Object properties are copied before redaction.
     * Key matching is case-insensitive.
     */
    private function redact(array $values): array
    {
        $blocked = $this->options['redact_keys'] ?? [
            'password',
            'passwd',
            'token',
            'access_token',
            'refresh_token',
            'secret',
            'authorization',
            'api_key',
            'credit_card',
        ];

        if (!is_array($blocked)) {
            throw new InvalidArgumentException(
                'The redact_keys option must be an array.'
            );
        }

        $blockedKeys = [];

        foreach ($blocked as $key) {
            if (is_string($key)) {
                $blockedKeys[strtolower($key)] = true;
            }
        }

        $activeArrayReferences = [];

        return $this->sanitizeArray(
            $values,
            $blockedKeys,
            new SplObjectStorage(),
            $activeArrayReferences
        );
    }

    /**
     * Recursively sanitize an array.
     */
    private function sanitizeArray(
        array $values,
        array $blockedKeys,
        SplObjectStorage $activeObjects,
        array &$activeArrayReferences
    ): array {
        $clean = [];

        foreach ($values as $key => $value) {
            $reference = ReflectionReference::fromArrayElement($values, $key);
            $referenceId = $reference === null
                ? null
                : bin2hex($reference->getId());

            if (
                $referenceId !== null &&
                isset($activeArrayReferences[$referenceId])
            ) {
                throw new InvalidArgumentException(
                    'Cyclic array references cannot be stored in audit data.'
                );
            }

            if ($referenceId !== null) {
                $activeArrayReferences[$referenceId] = true;
            }

            try {
                if (
                    is_string($key) &&
                    isset($blockedKeys[strtolower($key)])
                ) {
                    $clean[$key] = '[REDACTED]';
                } else {
                    $clean[$key] = $this->sanitizeValue(
                        $value,
                        $blockedKeys,
                        $activeObjects,
                        $activeArrayReferences
                    );
                }
            } finally {
                if ($referenceId !== null) {
                    unset($activeArrayReferences[$referenceId]);
                }
            }
        }

        return $clean;
    }

    /**
     * Sanitize nested arrays and objects.
     */
    private function sanitizeValue(
        mixed $value,
        array $blockedKeys,
        SplObjectStorage $activeObjects,
        array &$activeArrayReferences
    ): mixed {
        if (is_array($value)) {
            return $this->sanitizeArray(
                $value,
                $blockedKeys,
                $activeObjects,
                $activeArrayReferences
            );
        }

        if (!is_object($value)) {
            return $value;
        }

        if ($activeObjects->contains($value)) {
            throw new InvalidArgumentException(
                'Cyclic object references cannot be stored in audit data.'
            );
        }

        $properties = get_object_vars($value);

        if ($properties === [] && !$value instanceof stdClass) {
            throw new InvalidArgumentException(
                'Objects without public properties are not supported in audit data.'
            );
        }

        $activeObjects->attach($value);

        try {
            $clean = new stdClass();

            foreach ($properties as $key => $propertyValue) {
                if (isset($blockedKeys[strtolower((string) $key)])) {
                    $clean->{$key} = '[REDACTED]';
                } else {
                    $clean->{$key} = $this->sanitizeValue(
                        $propertyValue,
                        $blockedKeys,
                        $activeObjects,
                        $activeArrayReferences
                    );
                }
            }

            return $clean;
        } finally {
            $activeObjects->detach($value);
        }
    }

    private function clientIp(): ?string
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? null;

        return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP)
            ? $ip
            : null;
    }

    private function userAgent(): ?string
    {
        $agent = $_SERVER['HTTP_USER_AGENT'] ?? null;

        return is_string($agent)
            ? mb_substr($agent, 0, 500)
            : null;
    }
}
