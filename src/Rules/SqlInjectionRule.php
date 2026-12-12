<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Rules\Support\DynamicString;
use Yourboomax\SecurityScanner\Severity;

final class SqlInjectionRule extends AbstractPhpRule
{
    /** DB facade and connection methods whose first argument is raw SQL. */
    private const DB_METHODS = [
        'raw', 'select', 'selectone', 'selectresultsets', 'scalar', 'cursor', 'statement', 'unprepared', 'insert',
        'update', 'delete', 'affectingstatement',
    ];

    /** Query builder methods whose first argument is a raw SQL fragment. */
    private const BUILDER_METHODS = [
        'whereraw', 'orwhereraw', 'havingraw', 'orhavingraw', 'orderbyraw', 'groupbyraw', 'selectraw', 'fromraw',
    ];

    /** PDO and mysqli style calls. */
    private const DRIVER_FUNCTIONS = ['mysqli_query' => 1, 'mysqli_multi_query' => 1, 'mysqli_real_query' => 1, 'pg_query' => 1, 'sqlsrv_query' => 1];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'sql-injection',
            title: 'SQL injection in raw queries',
            summary: 'User input is built into SQL passed to DB::raw(), whereRaw(), DB::select() or a similar raw method, so an attacker can change the query.',
            severity: Severity::Critical,
            confidence: Confidence::High,
            cwe: 89,
            cweTitle: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
            owasp: Owasp::A05,
            fix: 'Keep the SQL constant and pass values as bindings: whereRaw("price > ?", [$price]). For column names and sort directions, map input to an allow list first.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        $sql = $this->sqlArgument($node, $context);

        if ($sql === null) {
            return;
        }

        [$method, $argument] = $sql;
        $taint = $context->taintOf($argument, Sink::Sql);

        if ($taint !== null) {
            $context->report(
                $this,
                $node,
                sprintf('%s reaches the SQL of %s(). Anyone who controls it can rewrite the query.', ucfirst($taint->describe()), $method),
                confidence: $taint->confidence(),
            );

            return;
        }

        if (! DynamicString::isBuilt($argument) || $context->isOperatorCode()) {
            return;
        }

        $parts = DynamicString::unsafeParts($argument, fn (Expr $part): bool => $this->isKnownSafe($part, $context));

        if ($parts !== []) {
            $context->report(
                $this,
                $node,
                sprintf('SQL for %s() is built with %s. No user input was traced into it, check where the value comes from.', $method, $context->slice($parts[0], 50)),
                severity: Severity::Medium,
                confidence: Confidence::Low,
            );
        }
    }

    /**
     * @return array{string, Expr}|null method name and its SQL argument
     */
    private function sqlArgument(Node $node, PhpContext $context): ?array
    {
        if ($node instanceof Expr\StaticCall) {
            $method = Code::methodName($node);

            if ($method === null) {
                return null;
            }

            if (in_array($method, self::DB_METHODS, true) && $context->isFacade($node->class, 'DB')) {
                return $this->first($node, 'DB::'.Code::methodLabel($node));
            }

            if (in_array($method, self::BUILDER_METHODS, true)) {
                return $this->first($node, Code::methodLabel($node));
            }

            return null;
        }

        if ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            $method = Code::methodName($node);

            if ($method === null) {
                return null;
            }

            if (in_array($method, self::BUILDER_METHODS, true)) {
                return $this->first($node, Code::methodLabel($node));
            }

            // Only a connection takes raw SQL. DB::table()->update() takes
            // an array and is safe, so the receiver has to be the connection.
            $receiver = $node->var;
            $receiverName = $receiver instanceof Expr\StaticCall || $receiver instanceof Expr\MethodCall ? Code::methodName($receiver) : null;
            $root = Code::chainRoot($node);
            $fromDb = $root instanceof Expr\StaticCall && $context->isFacade($root->class, 'DB');

            if ($fromDb && $receiverName === 'connection' && in_array($method, self::DB_METHODS, true)) {
                return $this->first($node, Code::methodLabel($node));
            }

            if ($fromDb && $receiverName === 'getpdo' && in_array($method, ['query', 'exec', 'prepare'], true)) {
                return $this->first($node, Code::methodLabel($node));
            }

            return null;
        }

        if ($node instanceof Expr\FuncCall) {
            $name = Code::funcName($node);

            if ($name !== null && isset(self::DRIVER_FUNCTIONS[$name])) {
                $argument = Code::arg($node, self::DRIVER_FUNCTIONS[$name]);

                return $argument !== null ? [$name, $argument] : null;
            }
        }

        return null;
    }

    /**
     * @return array{string, Expr}|null
     */
    private function first(Expr\CallLike $call, string $method): ?array
    {
        $argument = Code::arg($call, 0);

        return $argument !== null ? [$method, $argument] : null;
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

        return $taint !== null && $taint->isSanitizedFor(Sink::Sql);
    }
}
