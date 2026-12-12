<?php

namespace Yourboomax\SecurityScanner\Report;

use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Formatter\OutputFormatterStyle;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Terminal;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\ScanResult;
use Yourboomax\SecurityScanner\Severity;

final class ConsoleReporter implements Reporter
{
    public function __construct(private readonly ?Severity $failOn = null) {}

    public function render(ScanResult $result, OutputInterface $output): void
    {
        $this->registerStyles($output);

        $output->writeln('');
        $output->writeln(sprintf(' <options=bold>%s</> <fg=gray>%s</>', Brand::DISPLAY_NAME, Brand::version()));
        $output->writeln(sprintf(' <fg=gray>Scanned %d %s in %s (%.1fs)</>', $result->filesScanned, $result->filesScanned === 1 ? 'file' : 'files', $result->root, $result->seconds));

        $currentFile = null;

        foreach ($this->byFile($result->findings) as $file => $findings) {
            if ($file !== $currentFile) {
                $output->writeln('');
                $output->writeln(' <options=bold,underscore>'.OutputFormatter::escape($file).'</>');
                $currentFile = $file;
            }

            foreach ($findings as $finding) {
                $this->finding($finding, $output);
            }
        }

        $this->summary($result, $output);
    }

    private function finding(Finding $finding, OutputInterface $output): void
    {
        $style = 'sev-'.$finding->severity->value;

        $output->writeln('');
        $output->writeln(sprintf(
            ' <fg=gray>%5d</>  <%s> %s </>  <options=bold>%s</>  <fg=gray>%s confidence</>',
            $finding->line,
            $style,
            str_pad($finding->severity->label(), 8, ' ', STR_PAD_BOTH),
            $finding->rule->id,
            $finding->confidence->value,
        ));
        $output->writeln($this->wrap($finding->message, '        '));

        if ($finding->snippet !== '') {
            $output->writeln('        <fg=gray>│</> <fg=cyan>'.OutputFormatter::escape(mb_strimwidth($finding->snippet, 0, 110, '...')).'</>');
        }

        $output->writeln('        <fg=green>Fix:</> '.ltrim($this->wrap($finding->fix, '        ', 5)));
        $output->writeln(sprintf(
            '        <fg=gray>%s · %s · %s</>',
            $finding->rule->cweId(),
            OutputFormatter::escape($finding->rule->owasp->label()),
            $finding->rule->docsUrl(),
        ));
    }

    /**
     * Wraps long messages to the terminal width so they stay indented under
     * their finding instead of folding back to the first column.
     */
    private function wrap(string $text, string $indent, int $firstLineOffset = 0): string
    {
        $width = max(60, min(140, (new Terminal)->getWidth()) - strlen($indent) - 1);
        $wrapped = wordwrap(str_repeat(' ', $firstLineOffset).$text, $width, "\n", false);

        return implode("\n", array_map(
            fn (string $line): string => $indent.OutputFormatter::escape($line),
            explode("\n", substr($wrapped, $firstLineOffset)),
        ));
    }

    private function summary(ScanResult $result, OutputInterface $output): void
    {
        $output->writeln('');
        $output->writeln(' <fg=gray>'.str_repeat('─', 60).'</>');

        if ($result->findings === []) {
            $output->writeln(' <fg=green;options=bold>No issues found.</>');
        } else {
            $parts = [];
            foreach ($result->countsBySeverity() as $severity => $count) {
                if ($count > 0) {
                    $parts[] = sprintf('<sev-%s> %d %s </>', $severity, $count, $severity);
                }
            }

            $output->writeln(sprintf(
                ' <options=bold>%d %s</>  %s',
                count($result->findings),
                count($result->findings) === 1 ? 'issue' : 'issues',
                implode(' ', $parts),
            ));
        }

        $suppressed = array_filter([
            $result->ignoredInline > 0 ? $result->ignoredInline.' ignored inline' : null,
            $result->baselined > 0 ? $result->baselined.' in baseline' : null,
            $result->belowConfidence > 0 ? $result->belowConfidence.' below min confidence' : null,
        ]);

        if ($suppressed !== []) {
            $output->writeln(' <fg=gray>Not shown: '.implode(' · ', $suppressed).'</>');
        }

        if ($result->belowConfidence > 0) {
            $output->writeln(' <fg=gray>Low confidence findings are heuristics for review. Show them with --min-confidence=low.</>');
        }

        foreach ($result->notices as $notice) {
            $output->writeln(' <fg=yellow>Note:</> '.OutputFormatter::escape($notice));
        }

        foreach ($result->errors as $error) {
            $output->writeln(' <fg=yellow>Warning:</> '.OutputFormatter::escape($error));
        }

        if ($this->failOn !== null && $result->hasFindingsAtOrAbove($this->failOn)) {
            $output->writeln(sprintf(' <fg=red>Failing: at least one issue is %s or worse.</>', $this->failOn->value));
        }

        $output->writeln('');
    }

    /**
     * @param  list<Finding>  $findings
     * @return array<string, list<Finding>>
     */
    private function byFile(array $findings): array
    {
        $grouped = [];

        foreach ($findings as $finding) {
            $grouped[$finding->file][] = $finding;
        }

        // Files with the worst finding first, then by name.
        uksort($grouped, function (string $a, string $b) use ($grouped): int {
            $worst = fn (string $file): int => max(array_map(fn (Finding $finding): int => $finding->severity->rank(), $grouped[$file]));

            return [$worst($b), $a] <=> [$worst($a), $b];
        });

        foreach ($grouped as $file => $list) {
            usort($list, fn (Finding $a, Finding $b): int => $a->line <=> $b->line);
            $grouped[$file] = $list;
        }

        return $grouped;
    }

    private function registerStyles(OutputInterface $output): void
    {
        $formatter = $output->getFormatter();
        $formatter->setStyle('sev-critical', new OutputFormatterStyle('white', 'red', ['bold']));
        $formatter->setStyle('sev-high', new OutputFormatterStyle('black', 'red'));
        $formatter->setStyle('sev-medium', new OutputFormatterStyle('black', 'yellow'));
        $formatter->setStyle('sev-low', new OutputFormatterStyle('black', 'cyan'));
        $formatter->setStyle('sev-info', new OutputFormatterStyle('black', 'white'));
    }
}
