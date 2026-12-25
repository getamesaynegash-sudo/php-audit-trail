<?php

declare(strict_types=1);

namespace Getamesay\AuditTrail;

use InvalidArgumentException;
use PDO;

final class AuditReader
{
    private const ALLOWED_FILTERS = [
        'event',
        'actor_id',
        'subject_type',
        'subject_id',
        'from',
        'to',
    ];

    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * Search audit records using supported filters.
     *
     * @param array<string, string|int|null> $filters
     * @return array<int, array<string, mixed>>
     */
    public function search(
        array $filters = [],
        int $limit = 50,
        int $offset = 0
    ): array {
        $limit = max(1, min($limit, 200));
        $offset = max(0, $offset);

        foreach ($filters as $field => $value) {
            if (!is_string($field) ||
                !in_array($field, self::ALLOWED_FILTERS, true)
            ) {
                throw new InvalidArgumentException(
                    'Unsupported audit filter.'
                );
            }

            if (
                $value !== null &&
                !is_string($value) &&
                !is_int($value)
            ) {
                throw new InvalidArgumentException(
                    "Invalid value for audit filter: {$field}"
                );
            }
        }

        $where = [];
        $params = [];

        $columns = [
            'event',
            'actor_id',
            'subject_type',
            'subject_id',
        ];

        foreach ($columns as $field) {
            $value = $filters[$field] ?? null;

            if ($value !== null && $value !== '') {
                $where[] = "{$field} = :{$field}";
                $params[":{$field}"] = (string) $value;
            }
        }

        if (isset($filters['from']) && $filters['from'] !== '') {
            $where[] = 'created_at >= :from_date';
            $params[':from_date'] = (string) $filters['from'];
        }

        if (isset($filters['to']) && $filters['to'] !== '') {
            $where[] = 'created_at <= :to_date';
            $params[':to_date'] = (string) $filters['to'];
        }

        $sql = 'SELECT id, event, description, actor_id, subject_type,
                       subject_id, old_values, new_values, ip_address,
                       user_agent, request_id, metadata, created_at
                FROM audit_logs'
            . ($where ? ' WHERE ' . implode(' AND ', $where) : '')
            . ' ORDER BY id DESC LIMIT :limit OFFSET :offset';

        $stmt = $this->pdo->prepare($sql);

        foreach ($params as $key => $value) {
            $stmt->bindValue($key, $value, PDO::PARAM_STR);
        }

        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);

        $stmt->execute();

        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }
}
