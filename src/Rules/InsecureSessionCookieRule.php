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

final class InsecureSessionCookieRule extends AbstractPhpRule implements ProjectRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'insecure-session-cookie',
            title: 'Insecure session cookie settings',
            summary: 'The session cookie is readable by JavaScript (http_only false), sent over plain HTTP (secure false) or sent on cross site requests (same_site none), which makes session theft through XSS, sniffing or CSRF easier.',
            severity: Severity::Medium,
            confidence: Confidence::High,
            cwe: 1004,
            cweTitle: "Sensitive Cookie Without 'HttpOnly' Flag",
            owasp: Owasp::A02,
            fix: 'Keep the Laravel defaults: http_only true, same_site "lax", and secure from SESSION_SECURE_COOKIE=true in production.',
        );
    }

    public function appliesTo(SourceFile $file): bool
    {
        return $file->relativePath === 'config/session.php';
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Node\ArrayItem || ! $node->getAttribute('parent') instanceof Expr\Array_) {
            return;
        }

        // Only the top level of the returned config array.
        $array = $node->getAttribute('parent');
        if (! $array->getAttribute('parent') instanceof Node\Stmt\Return_) {
            return;
        }

        $key = Code::arrayKey($node);
        $value = $this->effectiveValue($node->value);

        if ($key === 'http_only' && Code::isFalse($value)) {
            $context->report($this, $node, '"http_only" => false lets JavaScript read the session cookie, so any XSS can steal sessions.', Severity::High);
        } elseif ($key === 'secure' && Code::isFalse($value)) {
            $context->report($this, $node, '"secure" => false sends the session cookie over plain HTTP in every environment.', confidence: Confidence::Medium);
        } elseif ($key === 'same_site' && strtolower((string) Code::stringValue($value)) === 'none') {
            $context->report($this, $node, '"same_site" => "none" sends the session cookie on requests from other sites, which removes a layer of CSRF protection.');
        }
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        foreach ($project->envFiles() as $env) {
            if (! $env->isProduction()) {
                continue;
            }

            if ($env->isFalse('SESSION_HTTP_ONLY')) {
                $findings->report($this, $env->relativePath, $env->line('SESSION_HTTP_ONLY'), sprintf('SESSION_HTTP_ONLY=false in %s lets JavaScript read the session cookie.', $env->name()), Severity::High);
            }

            if ($env->isFalse('SESSION_SECURE_COOKIE')) {
                $findings->report($this, $env->relativePath, $env->line('SESSION_SECURE_COOKIE'), sprintf('SESSION_SECURE_COOKIE=false in %s sends the session cookie over plain HTTP.', $env->name()));
            }

            if (strtolower((string) $env->get('SESSION_SAME_SITE')) === 'none') {
                $findings->report($this, $env->relativePath, $env->line('SESSION_SAME_SITE'), sprintf('SESSION_SAME_SITE=none in %s sends the session cookie on cross site requests.', $env->name()));
            }
        }
    }

    /**
     * A literal, or the default of env('X', default), which is what runs
     * when the variable is not set.
     */
    private function effectiveValue(Expr $value): ?Expr
    {
        if ($value instanceof Expr\FuncCall && Code::funcName($value) === 'env') {
            return Code::arg($value, 1);
        }

        if ($value instanceof Expr\Cast\Bool_) {
            return $this->effectiveValue($value->expr);
        }

        return $value;
    }
}
