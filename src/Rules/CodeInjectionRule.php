<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Severity;

final class CodeInjectionRule extends AbstractPhpRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'code-injection',
            title: 'Code injection with eval and friends',
            summary: 'eval(), create_function() or a dynamic call with a user chosen function name turns data into PHP code, which ends in remote code execution when the data comes from a user.',
            severity: Severity::Critical,
            confidence: Confidence::High,
            cwe: 95,
            cweTitle: "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')",
            owasp: Owasp::A05,
            fix: 'Remove eval(). Map the input to a fixed set of closures or class names (an allow list) and call those.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if ($node instanceof Expr\Eval_) {
            $taint = $context->taintOf($node->expr, Sink::Code);

            if ($taint !== null) {
                $context->report($this, $node, sprintf('%s is evaluated as PHP code by eval().', ucfirst($taint->describe())), confidence: $taint->confidence());
            } elseif (! Code::isConstant($node->expr)) {
                $context->report(
                    $this,
                    $node,
                    sprintf('eval() runs %s as PHP code. No user input was traced into it, but any future path from input is remote code execution.', $context->slice($node->expr, 50)),
                    severity: Severity::High,
                    confidence: Confidence::Medium,
                );
            }

            return;
        }

        if (! $node instanceof Expr\FuncCall) {
            return;
        }

        if (! $node->name instanceof Node\Name) {
            // $callback(...) where the function name comes from input.
            $taint = $node->name instanceof Expr ? $context->taintOf($node->name, Sink::Code) : null;

            if ($taint !== null) {
                $context->report($this, $node, sprintf('%s decides which function is called.', ucfirst($taint->describe())), severity: Severity::High, confidence: $taint->confidence());
            }

            return;
        }

        $name = Code::funcName($node);

        if ($name === 'create_function') {
            $taint = null;
            foreach (Code::args($node) as $arg) {
                $taint ??= $context->taintOf($arg->value, Sink::Code);
            }

            $context->report(
                $this,
                $node,
                $taint !== null
                    ? sprintf('%s is compiled as PHP code by create_function().', ucfirst($taint->describe()))
                    : 'create_function() compiles a string as PHP code like eval(). It was removed in PHP 8 and fails there.',
                severity: $taint !== null ? Severity::Critical : Severity::Medium,
                confidence: $taint?->confidence() ?? Confidence::High,
            );

            return;
        }

        if (in_array($name, ['call_user_func', 'call_user_func_array', 'forward_static_call', 'forward_static_call_array'], true)) {
            $callable = Code::arg($node, 0);
            $taint = $callable !== null ? $context->taintOf($callable, Sink::Code) : null;

            if ($taint !== null) {
                $context->report($this, $node, sprintf('%s decides which function %s() calls.', ucfirst($taint->describe()), $name), severity: Severity::High, confidence: $taint->confidence());
            }
        }
    }
}
