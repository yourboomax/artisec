<?php

namespace Yourboomax\SecurityScanner;

use Yourboomax\SecurityScanner\Rules\RuleMeta;

final class Finding
{
    public function __construct(
        public readonly RuleMeta $rule,
        public readonly string $file,
        public readonly int $line,
        public readonly string $message,
        public readonly Severity $severity,
        public readonly Confidence $confidence,
        public readonly string $fix,
        public readonly string $snippet = '',
    ) {}

    public function withSnippet(string $snippet): self
    {
        return new self($this->rule, $this->file, $this->line, $this->message, $this->severity, $this->confidence, $this->fix, $snippet);
    }

    public function withSeverity(Severity $severity): self
    {
        return new self($this->rule, $this->file, $this->line, $this->message, $severity, $this->confidence, $this->fix, $this->snippet);
    }

    /**
     * Built from the rule, the file and the trimmed source line instead of the
     * line number, so a baseline keeps matching when code above it moves.
     */
    public function fingerprint(): string
    {
        $code = preg_replace('/\s+/', ' ', trim($this->snippet)) ?? '';

        return substr(hash('sha256', $this->rule->id.'|'.$this->file.'|'.($code !== '' ? $code : $this->message)), 0, 32);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'rule' => $this->rule->id,
            'title' => $this->rule->title,
            'severity' => $this->severity->value,
            'confidence' => $this->confidence->value,
            'file' => $this->file,
            'line' => $this->line,
            'message' => $this->message,
            'fix' => $this->fix,
            'snippet' => $this->snippet,
            'cwe' => $this->rule->cweId(),
            'owasp' => $this->rule->owasp->value,
            'owasp_title' => $this->rule->owasp->title(),
            'docs' => $this->rule->docsUrl(),
            'fingerprint' => $this->fingerprint(),
        ];
    }
}
