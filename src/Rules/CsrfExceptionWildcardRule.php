<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Severity;

final class CsrfExceptionWildcardRule extends AbstractPhpRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'csrf-exception-wildcard',
            title: 'CSRF protection skipped with a wildcard',
            summary: 'A wildcard in the CSRF "except" list switches token checks off for every matching route. Any website can then submit forms there in the name of a logged in user.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 352,
            cweTitle: 'Cross-Site Request Forgery (CSRF)',
            owasp: Owasp::A01,
            fix: 'List exact webhook paths instead of patterns, and verify those webhooks with a signature. Routes used by your own forms should keep CSRF protection.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        // Laravel 10 and older: protected $except in VerifyCsrfToken.
        if ($node instanceof Stmt\Property && $this->isCsrfMiddleware($context)) {
            foreach ($node->props as $item) {
                if ($item->name->toString() === 'except' && $item->default instanceof Expr\Array_) {
                    $this->checkList($item->default, $context);
                }
            }

            return;
        }

        // Laravel 11+: $middleware->validateCsrfTokens(except: [...]) and
        // VerifyCsrfToken::except([...]).
        if (($node instanceof Expr\MethodCall && Code::methodName($node) === 'validatecsrftokens')
            || ($node instanceof Expr\StaticCall && Code::methodName($node) === 'except' && in_array(Code::shortClassName($node->class), ['VerifyCsrfToken', 'ValidateCsrfToken', 'PreventRequestForgery'], true))) {
            $list = Code::arg($node, 0, 'except');

            if ($list instanceof Expr\Array_) {
                $this->checkList($list, $context);
            }
        }
    }

    private function checkList(Expr\Array_ $list, PhpContext $context): void
    {
        foreach ($list->items as $item) {
            $pattern = $item !== null ? Code::stringValue($item->value) : null;

            if ($pattern === null || ! str_contains($pattern, '*')) {
                continue;
            }

            $everything = in_array(trim($pattern, '/ '), ['*', '**'], true);

            $context->report(
                $this,
                $item ?? $list,
                $everything
                    ? sprintf('"%s" in the CSRF except list turns CSRF protection off for the whole app.', $pattern)
                    : sprintf('"%s" in the CSRF except list skips token checks for every route under it, including ones added later.', $pattern),
                severity: $everything ? Severity::High : Severity::Medium,
                confidence: $everything ? Confidence::High : Confidence::Low,
            );
        }
    }

    private function isCsrfMiddleware(PhpContext $context): bool
    {
        $class = $context->class();

        return $class !== null && (
            in_array($class->shortName(), ['VerifyCsrfToken', 'ValidateCsrfToken'], true)
            || str_ends_with((string) $class->parent, 'VerifyCsrfToken')
            || str_ends_with((string) $class->parent, 'ValidateCsrfToken')
        );
    }
}
