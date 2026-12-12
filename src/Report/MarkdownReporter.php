<?php

namespace Yourboomax\SecurityScanner\Report;

use Symfony\Component\Console\Output\OutputInterface;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\ScanResult;

final class MarkdownReporter implements Reporter
{
    public function render(ScanResult $result, OutputInterface $output): void
    {
        $lines = [
            '# '.Brand::DISPLAY_NAME.' report',
            '',
            sprintf('Scanned %d %s. Found %d %s.', $result->filesScanned, $result->filesScanned === 1 ? 'file' : 'files', count($result->findings), count($result->findings) === 1 ? 'issue' : 'issues'),
            '',
            '| Severity | Count |',
            '| --- | ---: |',
        ];

        foreach ($result->countsBySeverity() as $severity => $count) {
            $lines[] = sprintf('| %s | %d |', ucfirst($severity), $count);
        }

        $suppressed = array_filter([
            $result->ignoredInline > 0 ? $result->ignoredInline.' ignored with inline comments' : null,
            $result->baselined > 0 ? $result->baselined.' in the baseline' : null,
            $result->belowConfidence > 0 ? $result->belowConfidence.' below the minimum confidence' : null,
        ]);

        if ($suppressed !== []) {
            $lines[] = '';
            $lines[] = 'Not shown: '.implode(', ', $suppressed).'.';
        }

        if ($result->findings !== []) {
            $lines[] = '';
            $lines[] = '## Findings';
        }

        foreach ($result->findings as $number => $finding) {
            $lines[] = '';
            $lines[] = sprintf('### %d. %s: %s', $number + 1, ucfirst($finding->severity->value), $finding->rule->title);
            $lines[] = '';
            $lines[] = sprintf('`%s:%d` rule `%s`, %s confidence', $finding->file, $finding->line, $finding->rule->id, $finding->confidence->value);
            $lines[] = '';
            $lines[] = $this->escape($finding->message);

            if ($finding->snippet !== '') {
                // A fence longer than any backtick run in the code, so the
                // snippet cannot close it and inject Markdown.
                preg_match_all('/`+/', $finding->snippet, $runs);
                $fence = str_repeat('`', max(3, ...array_map(fn (string $run): int => strlen($run) + 1, $runs[0] ?: [''])));

                $lines[] = '';
                $lines[] = $fence.$this->language($finding->file);
                $lines[] = $finding->snippet;
                $lines[] = $fence;
            }

            $lines[] = '';
            $lines[] = '**Fix:** '.$this->escape($finding->fix);
            $lines[] = '';
            $lines[] = sprintf(
                '[%s](%s), [OWASP %s](%s), [rule docs](%s)',
                $finding->rule->cweId(),
                $finding->rule->cweUrl(),
                $finding->rule->owasp->label(),
                $finding->rule->owasp->url(),
                $finding->rule->docsUrl(),
            );
        }

        foreach ([...$result->errors, ...$result->notices] as $index => $message) {
            if ($index === 0) {
                $lines[] = '';
                $lines[] = '## Scanner notes';
                $lines[] = '';
            }
            $lines[] = '- '.$this->escape($message);
        }

        $output->write(implode("\n", $lines)."\n", false, OutputInterface::OUTPUT_RAW);
    }

    private function escape(string $text): string
    {
        return str_replace(['<', '>'], ['&lt;', '&gt;'], $text);
    }

    private function language(string $file): string
    {
        return match (true) {
            str_ends_with($file, '.blade.php') => 'blade',
            str_ends_with($file, '.php') => 'php',
            str_ends_with($file, '.json'), str_ends_with($file, '.lock') => 'json',
            default => 'ini',
        };
    }
}
