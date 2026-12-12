<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Severity;

final class AppDebugEnabledRule extends AbstractPhpRule implements ProjectRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'app-debug-enabled',
            title: 'Debug mode in production',
            summary: 'APP_DEBUG=true or APP_ENV=local in a production env file, or debug hardcoded to true in config/app.php. Error pages then show stack traces, queries and environment values such as database passwords and APP_KEY.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 489,
            cweTitle: 'Active Debug Code',
            owasp: Owasp::A02,
            fix: 'Set APP_ENV=production and APP_DEBUG=false on the server, and keep config/app.php as \'debug\' => (bool) env(\'APP_DEBUG\', false).',
        );
    }

    public function appliesTo(SourceFile $file): bool
    {
        return $file->relativePath === 'config/app.php';
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Node\ArrayItem || Code::arrayKey($node) !== 'debug') {
            return;
        }

        $value = $node->value instanceof Expr\Cast\Bool_ ? $node->value->expr : $node->value;

        if (Code::isTrue($value)) {
            $context->report($this, $node, "'debug' => true is hardcoded, so every environment runs in debug mode whatever APP_DEBUG says.");
        } elseif ($value instanceof Expr\FuncCall && Code::funcName($value) === 'env' && Code::isTrue(Code::arg($value, 1))) {
            $context->report(
                $this,
                $node,
                "env('APP_DEBUG', true) falls back to debug mode when APP_DEBUG is missing on the server.",
                Severity::Medium,
            );
        }
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        foreach ($project->envFiles() as $env) {
            if ($env->isTemplate() || $env->isDevelopmentOnly()) {
                continue;
            }

            if ($env->isProduction()) {
                if ($env->isTrue('APP_DEBUG')) {
                    $findings->report($this, $env->relativePath, $env->line('APP_DEBUG'), sprintf('APP_DEBUG=true in %s, which is a production environment. Error pages will show secrets.', $env->name()));
                }

                if ($env->isProductionNamed() && in_array(strtolower((string) $env->get('APP_ENV')), ['local', 'development', 'dev', 'testing'], true)) {
                    $findings->report(
                        $this,
                        $env->relativePath,
                        $env->line('APP_ENV'),
                        sprintf('APP_ENV=%s in %s. Local mode turns on developer tools and relaxes checks that assume production.', $env->get('APP_ENV'), $env->name()),
                        Severity::Medium,
                    );
                }

                continue;
            }

            // A committed .env is likely what gets deployed.
            if ($env->isRealEnvironment() && $env->isTrue('APP_DEBUG') && $project->git->isTracked($env->relativePath)) {
                $findings->report(
                    $this,
                    $env->relativePath,
                    $env->line('APP_DEBUG'),
                    sprintf('%s is committed with APP_DEBUG=true. If it is deployed as is, production runs in debug mode.', $env->name()),
                    Severity::Medium,
                    Confidence::Medium,
                );
            }
        }
    }
}
