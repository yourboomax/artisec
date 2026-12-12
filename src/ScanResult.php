<?php

namespace Yourboomax\SecurityScanner;

final class ScanResult
{
    /**
     * @param  list<Finding>  $findings  Sorted, most severe first.
     * @param  list<string>  $errors  Files that did not parse and rules that crashed.
     * @param  list<string>  $notices  Rules that could not run here, such as the audit without composer.
     */
    public function __construct(
        public readonly string $root,
        public readonly array $findings,
        public readonly int $filesScanned,
        public readonly int $ignoredInline = 0,
        public readonly int $baselined = 0,
        public readonly int $belowConfidence = 0,
        public readonly array $errors = [],
        public readonly array $notices = [],
        public readonly float $seconds = 0.0,
    ) {}

    /**
     * @return array<string, int> severity => count, every severity present
     */
    public function countsBySeverity(): array
    {
        $counts = array_fill_keys(array_column(Severity::cases(), 'value'), 0);

        foreach ($this->findings as $finding) {
            $counts[$finding->severity->value]++;
        }

        return $counts;
    }

    public function hasFindingsAtOrAbove(?Severity $threshold): bool
    {
        if ($threshold === null) {
            return false;
        }

        foreach ($this->findings as $finding) {
            if ($finding->severity->atLeast($threshold)) {
                return true;
            }
        }

        return false;
    }
}
