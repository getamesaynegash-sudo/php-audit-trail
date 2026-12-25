<?php

declare(strict_types=1);

namespace Getamesay\AuditTrail;

use JsonException;
use PDO;
use InvalidArgumentException;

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

        $clean = [];

        foreach ($values as $key => $value) {
            if (
                is_string($key) &&
                isset($blockedKeys[strtolower($key)])
            ) {
                $clean[$key] = '[REDACTED]';
            } elseif (is_array($value)) {
                $clean[$key] = $this->redact($value);
            } else {
                $clean[$key] = $value;
            }
        }

        return $clean;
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
