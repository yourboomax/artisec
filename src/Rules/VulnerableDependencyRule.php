<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\Composer\ComposerAuditRunner;
use Yourboomax\SecurityScanner\Composer\ComposerAuditUnavailable;
use Yourboomax\SecurityScanner\Composer\ProcessComposerAuditRunner;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Severity;

final class VulnerableDependencyRule extends AbstractRule implements ProjectRule
{
    public function __construct(private readonly ComposerAuditRunner $runner = new ProcessComposerAuditRunner) {}

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'vulnerable-dependency',
            title: 'Dependency with a known vulnerability',
            summary: 'composer.lock pins a package version with a published security advisory, found by "composer audit".',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 1395,
            cweTitle: 'Dependency on Vulnerable Third-Party Component',
            owasp: Owasp::A03,
            fix: 'Update the package to a fixed version (composer update vendor/package --with-dependencies) and run composer audit again.',
        );
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        if (! $project->config->composerAudit || ! $project->exists('composer.lock')) {
            return;
        }

        try {
            $report = $this->runner->audit($project->root);
        } catch (ComposerAuditUnavailable $error) {
            throw new RuleSkipped($error->getMessage(), 0, $error);
        }

        $advisories = $report['advisories'] ?? [];

        if (! is_array($advisories) || $advisories === []) {
            return;
        }

        $lock = $project->file('composer.lock');
        $versions = $this->lockedVersions((string) $lock?->contents());

        foreach ($advisories as $package => $list) {
            if (! is_array($list) || $list === []) {
                continue;
            }

            $list = array_values(array_filter($list, 'is_array'));
            $severity = $this->worstSeverity($list);
            $labels = array_map(fn (array $advisory): string => (string) ($advisory['cve'] ?? $advisory['advisoryId'] ?? '?'), $list);
            $first = $list[0];

            $findings->report(
                $this,
                'composer.lock',
                $this->lineOf($lock?->lines() ?? [], (string) $package),
                sprintf(
                    '%s %s has %d known %s (%s). For example: %s.',
                    $package,
                    $versions[$package] ?? '',
                    count($list),
                    count($list) === 1 ? 'advisory' : 'advisories',
                    implode(', ', array_slice(array_unique($labels), 0, 5)).(count($labels) > 5 ? ', ...' : ''),
                    rtrim((string) ($first['title'] ?? 'see composer audit'), '.'),
                ),
                $severity,
                fix: sprintf('composer update %s --with-dependencies, then run composer audit. Details: %s', $package, (string) ($first['link'] ?? 'composer audit')),
            );
        }
    }

    /**
     * @param  list<array<mixed>>  $advisories
     */
    private function worstSeverity(array $advisories): Severity
    {
        $worst = null;

        foreach ($advisories as $advisory) {
            $severity = Severity::tryFrom(strtolower((string) ($advisory['severity'] ?? ''))) ?? Severity::High;

            if ($worst === null || $severity->rank() > $worst->rank()) {
                $worst = $severity;
            }
        }

        return $worst ?? Severity::High;
    }

    /**
     * @return array<string, string>
     */
    private function lockedVersions(string $lock): array
    {
        $data = json_decode($lock, true);
        $versions = [];

        foreach (['packages', 'packages-dev'] as $section) {
            foreach (is_array($data) && is_array($data[$section] ?? null) ? $data[$section] : [] as $package) {
                if (is_array($package) && isset($package['name'], $package['version'])) {
                    $versions[(string) $package['name']] = (string) $package['version'];
                }
            }
        }

        return $versions;
    }

    /**
     * @param  list<string>  $lines
     */
    private function lineOf(array $lines, string $package): int
    {
        foreach ($lines as $index => $line) {
            if (str_contains($line, '"name": "'.$package.'"')) {
                return $index + 1;
            }
        }

        return 1;
    }
}
