<?php

declare(strict_types=1);

namespace Getamesay\AuditTrail;

use PDO;
use InvalidArgumentException;

final class AuditReader
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function search(array $filters = [], int $limit = 50, int $offset = 0): array
    {
        $limit = max(1, min($limit, 200));
        $offset = max(0, $offset);

        $allowed = ['event', 'actor_id', 'subject_type', 'subject_id'];
        $where = [];
        $params = [];

        foreach ($allowed as $field) {
            if (isset($filters[$field]) && $filters[$field] !== '') {
                $where[] = "{$field} = :{$field}";
                $params[":{$field}"] = (string) $filters[$field];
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

        $sql = 'SELECT id, event, description, actor_id, subject_type, subject_id,
                       old_values, new_values, ip_address, user_agent, request_id,
                       metadata, created_at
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
