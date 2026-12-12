<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Rules\Support\DynamicString;
use Yourboomax\SecurityScanner\Severity;

final class CommandInjectionRule extends AbstractPhpRule
{
    private const FUNCTIONS = ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'proc_open', 'pcntl_exec'];

    /** Laravel Process facade methods that take a command. */
    private const PROCESS_METHODS = ['run', 'start', 'command', 'pipe', 'concurrently', 'forever'];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'command-injection',
            title: 'OS command injection',
            summary: 'User input is part of a shell command run by exec(), shell_exec(), system(), passthru(), proc_open(), backticks or Process with a command string, so an attacker can run their own commands on the server.',
            severity: Severity::Critical,
            confidence: Confidence::High,
            cwe: 78,
            cweTitle: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
            owasp: Owasp::A05,
            fix: 'Pass the command as an array, Process::run(["convert", $path, $target]), so no shell parses it. If a shell string is unavoidable, wrap every value in escapeshellarg().',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        $command = $this->command($node, $context);

        if ($command === null) {
            return;
        }

        [$label, $argument] = $command;

        // An argument array never goes through a shell.
        if ($argument instanceof Expr\Array_) {
            return;
        }

        $taint = $context->taintOf($argument, Sink::Command);

        if ($taint !== null) {
            $context->report(
                $this,
                $node,
                sprintf('%s is part of the command run by %s. Shell characters such as ; | $( ) let it run any command.', ucfirst($taint->describe()), $label),
                confidence: $taint->confidence(),
            );

            return;
        }

        if (! $context->isOperatorCode() && DynamicString::isBuilt($argument) && DynamicString::unsafeParts($argument, fn (Expr $part): bool => $this->isKnownSafe($part, $context)) !== [] && ! $this->escapesEveryPart($argument, $context)) {
            $context->report(
                $this,
                $node,
                sprintf('The command for %s is built from %s without escapeshellarg(). No user input was traced into it, check where the value comes from.', $label, $context->slice(DynamicString::unsafeParts($argument, fn (Expr $part): bool => $this->isKnownSafe($part, $context))[0], 50)),
                severity: Severity::Medium,
                confidence: Confidence::Low,
            );
        }
    }

    /**
     * @return array{string, Expr}|null
     */
    private function command(Node $node, PhpContext $context): ?array
    {
        if ($node instanceof Expr\ShellExec) {
            return ['backticks', new Scalar\InterpolatedString($node->parts, $node->getAttributes())];
        }

        if ($node instanceof Expr\FuncCall) {
            $name = Code::funcName($node);
            $argument = Code::arg($node, 0);

            return $name !== null && in_array($name, self::FUNCTIONS, true) && $argument !== null ? [$name.'()', $argument] : null;
        }

        if ($node instanceof Expr\StaticCall) {
            $method = Code::methodName($node);
            $argument = Code::arg($node, 0, 'command');

            if ($argument === null || $method === null) {
                return null;
            }

            if ($method === 'fromshellcommandline' && Code::shortClassName($node->class) === 'Process') {
                return ['Process::fromShellCommandline()', $argument];
            }

            if (in_array($method, self::PROCESS_METHODS, true) && $context->isFacade($node->class, 'Process')) {
                return ['Process::'.Code::methodLabel($node).'()', $argument];
            }

            return null;
        }

        if ($node instanceof Expr\MethodCall && in_array(Code::methodName($node), self::PROCESS_METHODS, true)) {
            $root = Code::chainRoot($node);
            $argument = Code::arg($node, 0, 'command');

            if ($argument !== null && $root instanceof Expr\StaticCall && $context->isFacade($root->class, 'Process')) {
                return ['Process::...->'.Code::methodLabel($node).'()', $argument];
            }

            return null;
        }

        if ($node instanceof Expr\New_ && Code::shortClassName($node->class) === 'Process') {
            $argument = Code::arg($node, 0, 'command');

            return $argument !== null ? ['new Process()', $argument] : null;
        }

        return null;
    }

    private function escapesEveryPart(Expr $argument, PhpContext $context): bool
    {
        foreach (DynamicString::unsafeParts($argument, fn (Expr $part): bool => $this->isKnownSafe($part, $context)) as $part) {
            if (! ($part instanceof Expr\FuncCall && in_array(Code::funcName($part), ['escapeshellarg', 'escapeshellcmd'], true))) {
                return false;
            }
        }

        return true;
    }

    /**
     * Fixed values, and input that was validated or sanitized for this sink.
     */
    private function isKnownSafe(Expr $part, PhpContext $context): bool
    {
        if ($context->taint->isConstantValue($part)) {
            return true;
        }

        $taint = $context->taint->of($part);

        return $taint !== null && $taint->isSanitizedFor(Sink::Command);
    }
}
