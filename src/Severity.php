<?php

namespace Yourboomax\SecurityScanner;

enum Severity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';
    case Info = 'info';

    public function rank(): int
    {
        return match ($this) {
            self::Critical => 5,
            self::High => 4,
            self::Medium => 3,
            self::Low => 2,
            self::Info => 1,
        };
    }

    public function atLeast(self $other): bool
    {
        return $this->rank() >= $other->rank();
    }

    public function label(): string
    {
        return strtoupper($this->value);
    }

    public function sarifLevel(): string
    {
        return match ($this) {
            self::Critical, self::High => 'error',
            self::Medium => 'warning',
            self::Low, self::Info => 'note',
        };
    }

    /**
     * GitHub code scanning reads this number to show critical, high, medium
     * or low, so each case sits inside the band GitHub documents for it.
     */
    public function securitySeverityScore(): string
    {
        return match ($this) {
            self::Critical => '9.5',
            self::High => '8.0',
            self::Medium => '5.5',
            self::Low => '3.0',
            self::Info => '0.5',
        };
    }

    public static function fromName(string $name): self
    {
        return self::tryFrom(strtolower(trim($name)))
            ?? throw new \InvalidArgumentException(sprintf(
                'Unknown severity "%s". Use one of: %s.',
                $name,
                implode(', ', array_column(self::cases(), 'value')),
            ));
    }
}
