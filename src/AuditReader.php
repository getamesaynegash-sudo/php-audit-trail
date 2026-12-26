<?php

declare(strict_types=1);

namespace Getamesay\AuditTrail;

use DateTimeImmutable;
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
        $this->pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION
        );
    }

    /**
     * Search audit records using supported filters.
     *
     * Accepted date formats:
     * - YYYY-MM-DD
     * - YYYY-MM-DD HH:MM:SS
     *
     * A date-only "to" value includes the entire specified day.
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
            if (
                !is_string($field) ||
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

        $from = null;
        $to = null;

        if (isset($filters['from']) && $filters['from'] !== '') {
            $from = $this->normalizeDate(
                (string) $filters['from'],
                false
            );

            $where[] = 'created_at >= :from_date';
            $params[':from_date'] = $from;
        }

        if (isset($filters['to']) && $filters['to'] !== '') {
            $to = $this->normalizeDate(
                (string) $filters['to'],
                true
            );

            $where[] = 'created_at <= :to_date';
            $params[':to_date'] = $to;
        }

        if (
            $from !== null &&
            $to !== null &&
            $from > $to
        ) {
            throw new InvalidArgumentException(
                'The start date must not be later than the end date.'
            );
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

    /**
     * Validate and normalize a date filter.
     *
     * Date-only values are expanded to the beginning or end
     * of the specified day.
     */
    private function normalizeDate(
        string $value,
        bool $isEndDate
    ): string {
        $value = trim($value);

        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $value)) {
            $date = DateTimeImmutable::createFromFormat(
                '!Y-m-d',
                $value
            );

            $errors = DateTimeImmutable::getLastErrors();

            if (
                $date === false ||
                ($errors !== false &&
                    ($errors['warning_count'] > 0 ||
                     $errors['error_count'] > 0)) ||
                $date->format('Y-m-d') !== $value
            ) {
                throw new InvalidArgumentException(
                    "Invalid date filter: {$value}"
                );
            }

            return $date->format(
                $isEndDate ? 'Y-m-d 23:59:59' : 'Y-m-d 00:00:00'
            );
        }

        if (preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $value)) {
            $date = DateTimeImmutable::createFromFormat(
                '!Y-m-d H:i:s',
                $value
            );

            $errors = DateTimeImmutable::getLastErrors();

            if (
                $date === false ||
                ($errors !== false &&
                    ($errors['warning_count'] > 0 ||
                     $errors['error_count'] > 0)) ||
                $date->format('Y-m-d H:i:s') !== $value
            ) {
                throw new InvalidArgumentException(
                    "Invalid date-time filter: {$value}"
                );
            }

            return $value;
        }

        throw new InvalidArgumentException(
            "Unsupported date format: {$value}"
        );
    }
}
