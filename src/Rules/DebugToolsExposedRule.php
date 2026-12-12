<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Severity;

final class DebugToolsExposedRule extends AbstractPhpRule implements ProjectRule
{
    /** Gates that guard developer dashboards. */
    private const DASHBOARD_GATES = ['viewTelescope', 'viewHorizon', 'viewPulse', 'viewLogViewer', 'viewWebTinker', 'viewLarecipe', 'viewApiDocs'];

    /** Facades whose auth() callback decides who sees the dashboard. */
    private const DASHBOARD_FACADES = ['Telescope', 'Horizon', 'LogViewer', 'Pulse'];

    /** Packages meant for require-dev, with what they expose. */
    private const DEV_PACKAGES = [
        'barryvdh/laravel-debugbar' => 'the debug bar with queries, session data and request details',
        'itsgoingd/clockwork' => 'the /__clockwork endpoint with request and query details',
        'spatie/laravel-web-tinker' => 'a browser shell that runs PHP code',
        'facade/ignition' => 'the Ignition error page, which had a remote code execution bug (CVE-2021-3129)',
    ];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'debug-tools-exposed',
            title: 'Debug tools exposed in production',
            summary: 'Debugbar, Telescope, Horizon, Ignition or a similar developer tool is switched on for everyone or shipped to production, which exposes queries, sessions, environment values and sometimes code execution.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 489,
            cweTitle: 'Active Debug Code',
            owasp: Owasp::A02,
            fix: 'Install debug packages with --dev, keep their "enabled" settings tied to env variables that are false in production, and make dashboard gates check for specific admin users.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        $path = $context->file->relativePath;

        if ($node instanceof Node\ArrayItem && $path === 'config/debugbar.php' && Code::arrayKey($node) === 'enabled' && Code::isTrue($node->value) && $this->isTopLevel($node)) {
            $context->report($this, $node, 'Debugbar is enabled with a literal true, so it shows on every environment, production included.');

            return;
        }

        if ($node instanceof Node\ArrayItem && $path === 'config/ignition.php' && Code::arrayKey($node) === 'enable_runnable_solutions' && Code::isTrue($node->value) && $this->isTopLevel($node)) {
            $context->report($this, $node, 'Ignition runnable solutions are enabled with a literal true. They let the error page run code on the server.');

            return;
        }

        if ($node instanceof Expr\StaticCall && Code::methodName($node) === 'define' && $context->isFacade($node->class, 'Gate')) {
            $gate = Code::stringValue(Code::arg($node, 0));
            $callback = Code::arg($node, 1);

            if ($gate !== null && in_array($gate, self::DASHBOARD_GATES, true) && $callback !== null && $this->alwaysTrue($callback)) {
                $context->report($this, $node, sprintf('The %s gate always returns true, so every visitor can open the dashboard.', $gate));
            }

            return;
        }

        if ($node instanceof Expr\StaticCall && Code::methodName($node) === 'auth') {
            $facade = Code::shortClassName($node->class);
            $callback = Code::arg($node, 0);

            if (in_array($facade, self::DASHBOARD_FACADES, true) && $callback !== null && $this->alwaysTrue($callback)) {
                $context->report($this, $node, sprintf('%s::auth() always returns true, so every visitor can open the dashboard.', $facade));
            }
        }
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        $require = $project->composerJson()['require'] ?? [];

        if (is_array($require)) {
            foreach (self::DEV_PACKAGES as $package => $exposes) {
                if (isset($require[$package])) {
                    $findings->report(
                        $this,
                        'composer.json',
                        $this->lineOf($project, 'composer.json', '"'.$package.'"'),
                        sprintf('%s is in "require", so production installs ship %s. It turns on whenever debug mode does.', $package, $exposes),
                        Severity::Medium,
                        Confidence::Medium,
                        sprintf('Move it to require-dev: composer remove %1$s && composer require --dev %1$s', $package),
                    );
                }
            }
        }

        foreach ($project->envFiles() as $env) {
            if (! $env->isProduction()) {
                continue;
            }

            foreach (['DEBUGBAR_ENABLED' => 'Debugbar', 'IGNITION_ENABLE_RUNNABLE_SOLUTIONS' => 'Ignition runnable solutions', 'CLOCKWORK_ENABLE' => 'Clockwork'] as $key => $tool) {
                if ($env->isTrue($key)) {
                    $findings->report($this, $env->relativePath, $env->line($key), sprintf('%s=true in %s turns on %s in production.', $key, $env->name(), $tool));
                }
            }
        }
    }

    /**
     * An item of the array the config file returns, not of a nested one such
     * as debugbar's 'storage' => ['enabled' => true].
     */
    private function isTopLevel(Node\ArrayItem $item): bool
    {
        return $item->getAttribute('parent')?->getAttribute('parent') instanceof Stmt\Return_;
    }

    private function alwaysTrue(Expr $callback): bool
    {
        if ($callback instanceof Expr\ArrowFunction) {
            return Code::isTrue($callback->expr);
        }

        if ($callback instanceof Expr\Closure) {
            $statements = array_values(array_filter($callback->stmts, fn (Stmt $statement): bool => ! $statement instanceof Stmt\Nop));

            return count($statements) === 1 && $statements[0] instanceof Stmt\Return_ && Code::isTrue($statements[0]->expr);
        }

        return false;
    }

    private function lineOf(Project $project, string $file, string $needle): int
    {
        foreach ($project->file($file)?->lines() ?? [] as $index => $line) {
            if (str_contains($line, $needle)) {
                return $index + 1;
            }
        }

        return 1;
    }
}
