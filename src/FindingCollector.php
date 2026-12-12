<?php

namespace Yourboomax\SecurityScanner;

use Yourboomax\SecurityScanner\Rules\Rule;

final class FindingCollector
{
    /** @var list<Finding> */
    private array $findings = [];

    public function report(
        Rule $rule,
        string $file,
        int $line,
        string $message,
        ?Severity $severity = null,
        ?Confidence $confidence = null,
        ?string $fix = null,
    ): void {
        $meta = $rule->meta();

        $this->findings[] = new Finding(
            rule: $meta,
            file: $file,
            line: max(1, $line),
            message: $message,
            severity: $severity ?? $meta->severity,
            confidence: $confidence ?? $meta->confidence,
            fix: $fix ?? $meta->fix,
        );
    }

    /**
     * @return list<Finding>
     */
    public function all(): array
    {
        return $this->findings;
    }
}
