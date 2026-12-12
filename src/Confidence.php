<?php

namespace Yourboomax\SecurityScanner;

enum Confidence: string
{
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';

    public function rank(): int
    {
        return match ($this) {
            self::High => 3,
            self::Medium => 2,
            self::Low => 1,
        };
    }

    public function atLeast(self $other): bool
    {
        return $this->rank() >= $other->rank();
    }

    public function lowest(self $other): self
    {
        return $this->rank() <= $other->rank() ? $this : $other;
    }

    public function sarifPrecision(): string
    {
        return $this->value;
    }

    public static function fromName(string $name): self
    {
        return self::tryFrom(strtolower(trim($name)))
            ?? throw new \InvalidArgumentException(sprintf(
                'Unknown confidence "%s". Use one of: high, medium, low.',
                $name,
            ));
    }
}
