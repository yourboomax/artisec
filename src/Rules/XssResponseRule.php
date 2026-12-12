<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Php\Taint\TaintKind;
use Yourboomax\SecurityScanner\Severity;

final class XssResponseRule extends AbstractPhpRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'xss-response',
            title: 'Reflected XSS in a response',
            summary: 'User input is echoed, printed, returned as a string from a controller or route, or passed to response()->make() without escaping, so the browser runs any HTML and JavaScript in it.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 79,
            cweTitle: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
            owasp: Owasp::A05,
            fix: 'Render through a Blade view with {{ }}, wrap the value in e(), or return response()->json() so the browser does not treat it as HTML.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        foreach ($this->outputs($node, $context) as [$label, $value]) {
            $taint = $context->taintOf($value, Sink::Html);

            // Arrays become JSON responses, and echo prints "Array".
            if ($taint === null || $taint->kind === TaintKind::UploadedFile || $taint->isArray) {
                continue;
            }

            $context->report(
                $this,
                $node,
                sprintf('%s is sent to the browser by %s without escaping.', ucfirst($taint->describe()), $label),
                confidence: $label === 'response()' ? $taint->confidence()->lowest(Confidence::Medium) : $taint->confidence(),
            );

            return;
        }
    }

    /**
     * @return list<array{string, Expr}>
     */
    private function outputs(Node $node, PhpContext $context): array
    {
        if ($node instanceof Stmt\Echo_) {
            return array_values(array_map(fn (Expr $expr): array => ['echo', $expr], $node->exprs));
        }

        if ($node instanceof Expr\Print_) {
            return [['print', $node->expr]];
        }

        if ($node instanceof Expr\Exit_ && $node->expr !== null) {
            return [['exit()', $node->expr]];
        }

        if ($node instanceof Expr\FuncCall) {
            $name = Code::funcName($node);
            $first = Code::arg($node, 0);

            if ($first !== null && in_array($name, ['printf', 'vprintf'], true)) {
                return array_map(fn (Node\Arg $arg): array => [$name.'()', $arg->value], Code::args($node));
            }

            if ($first !== null && $name === 'response') {
                return [['response()', $first]];
            }

            return [];
        }

        if ($node instanceof Expr\MethodCall && Code::methodName($node) === 'make') {
            $root = Code::chainRoot($node);
            $first = Code::arg($node, 0, 'content');

            return $first !== null && $root instanceof Expr\FuncCall && Code::funcName($root) === 'response'
                ? [['response()->make()', $first]]
                : [];
        }

        if ($node instanceof Expr\StaticCall && Code::methodName($node) === 'make' && $context->isFacade($node->class, 'Response')) {
            $first = Code::arg($node, 0, 'content');

            return $first !== null ? [['Response::make()', $first]] : [];
        }

        if ($node instanceof Expr\New_ && in_array(Code::className($node->class), ['Illuminate\Http\Response', 'Symfony\Component\HttpFoundation\Response', 'Response'], true)) {
            $first = Code::arg($node, 0, 'content');

            return $first !== null ? [['new Response()', $first]] : [];
        }

        // A string returned from an action becomes a text/html response.
        if ($node instanceof Stmt\Return_ && $node->expr !== null && $this->isActionReturn($context)) {
            return [['returning it from '.($context->isRoutesFile() ? 'a route closure' : 'a controller action'), $node->expr]];
        }

        return [];
    }

    private function isActionReturn(PhpContext $context): bool
    {
        $function = $context->function();

        if ($function instanceof Stmt\ClassMethod) {
            return $function->isPublic() && ! $function->isStatic() && ! str_starts_with($function->name->toString(), '__')
                && ($context->class()?->isController() ?? false);
        }

        return $function instanceof Expr\Closure && $context->isRoutesFile()
            && $function->getAttribute('parent') instanceof Node\Arg;
    }
}
