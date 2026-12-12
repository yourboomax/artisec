<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Severity;

final class RuleMeta
{
    /**
     * @param  string  $summary  One sentence on what the rule finds and why it matters.
     * @param  string  $fix  Default fix hint, a finding can give a more specific one.
     * @param  Confidence  $confidence  Typical confidence, a finding can be lower or higher.
     */
    public function __construct(
        public readonly string $id,
        public readonly string $title,
        public readonly string $summary,
        public readonly Severity $severity,
        public readonly Confidence $confidence,
        public readonly int $cwe,
        public readonly string $cweTitle,
        public readonly Owasp $owasp,
        public readonly string $fix,
    ) {}

    public function cweId(): string
    {
        return 'CWE-'.$this->cwe;
    }

    public function cweUrl(): string
    {
        return 'https://cwe.mitre.org/data/definitions/'.$this->cwe.'.html';
    }

    public function docsUrl(): string
    {
        return Brand::ruleDocsUrl($this->id);
    }
}
