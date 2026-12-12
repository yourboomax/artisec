<?php

namespace Yourboomax\SecurityScanner;

use Yourboomax\SecurityScanner\Php\RuleRunner;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Rules\BladeRule;
use Yourboomax\SecurityScanner\Rules\PhpRule;
use Yourboomax\SecurityScanner\Rules\ProjectRule;
use Yourboomax\SecurityScanner\Rules\Rule;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;
use Yourboomax\SecurityScanner\Rules\RuleSkipped;

final class Scanner
{
    /**
     * @param  list<Rule>  $rules
     */
    public function __construct(private readonly array $rules) {}

    public static function withDefaultRules(): self
    {
        return new self(RuleRegistry::all());
    }

    /**
     * @return list<Rule>
     */
    public function rules(): array
    {
        return $this->rules;
    }

    /**
     * @param  (callable(string): void)|null  $progress  Called with each file path before it is scanned.
     */
    public function scan(Project $project, ?Baseline $baseline = null, ?callable $progress = null): ScanResult
    {
        $started = microtime(true);
        $config = $project->config;
        $rules = array_values(array_filter($this->rules, fn (Rule $rule): bool => $config->isRuleEnabled($rule->meta()->id)));

        $phpRules = array_values(array_filter($rules, fn (Rule $rule): bool => $rule instanceof PhpRule));
        $bladeRules = array_values(array_filter($rules, fn (Rule $rule): bool => $rule instanceof BladeRule));
        $projectRules = array_values(array_filter($rules, fn (Rule $rule): bool => $rule instanceof ProjectRule));

        $collector = new FindingCollector;
        $errors = [];

        foreach ($project->phpFiles() as $file) {
            if ($progress !== null) {
                $progress($file->relativePath);
            }

            array_push($errors, ...RuleRunner::run($file, $phpRules, $collector, $project));

            if ($file->parseError() !== null) {
                $errors[] = sprintf('%s could not be parsed: %s', $file->relativePath, $file->parseError());
            }

            $file->release();
        }

        foreach ($project->bladeFiles() as $file) {
            if ($progress !== null) {
                $progress($file->relativePath);
            }

            foreach ($bladeRules as $rule) {
                try {
                    $rule->checkBlade($file, $collector);
                } catch (\Throwable $error) {
                    $errors[] = sprintf('%s crashed on %s: %s', $rule->meta()->id, $file->relativePath, $error->getMessage());
                }
            }
        }

        $notices = [];

        foreach ($projectRules as $rule) {
            try {
                $rule->checkProject($project, $collector);
            } catch (RuleSkipped $skipped) {
                $notices[] = sprintf('%s skipped: %s', $rule->meta()->id, $skipped->getMessage());
            } catch (\Throwable $error) {
                $errors[] = sprintf('%s crashed: %s', $rule->meta()->id, $error->getMessage());
            }
        }

        $ignore = new InlineIgnore(array_map(fn (Rule $rule): string => $rule->meta()->id, $this->rules));
        $findings = [];
        $seen = [];
        $ignoredInline = 0;
        $belowConfidence = 0;

        foreach ($collector->all() as $finding) {
            $key = $finding->rule->id.'|'.$finding->file.'|'.$finding->line.'|'.$finding->message;
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;

            if (! $finding->confidence->atLeast($config->minConfidence)) {
                $belowConfidence++;

                continue;
            }

            $source = $project->file($finding->file);
            $line = $source?->line($finding->line) ?? '';

            if ($source !== null && $ignore->suppresses($finding, $line, $source->line($finding->line - 1))) {
                $ignoredInline++;

                continue;
            }

            $finding = $finding->withSnippet(mb_substr(trim($line), 0, 240));

            if (isset($config->severityOverrides[$finding->rule->id])) {
                $finding = $finding->withSeverity($config->severityOverrides[$finding->rule->id]);
            }

            $findings[] = $finding;
        }

        $baselined = 0;
        if ($baseline !== null) {
            [$findings, $baselined] = $baseline->filter($findings);
        }

        usort($findings, fn (Finding $a, Finding $b): int => [$b->severity->rank(), $a->file, $a->line, $a->rule->id]
            <=> [$a->severity->rank(), $b->file, $b->line, $b->rule->id]);

        return new ScanResult(
            root: $project->root,
            findings: $findings,
            filesScanned: count($project->phpFiles()) + count($project->bladeFiles()),
            ignoredInline: $ignoredInline,
            baselined: $baselined,
            belowConfidence: $belowConfidence,
            errors: $errors,
            notices: $notices,
            seconds: microtime(true) - $started,
        );
    }
}
