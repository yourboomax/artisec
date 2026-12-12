<?php

namespace Yourboomax\SecurityScanner\Php;

use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\ArrayItem;
use PhpParser\Node\Expr;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;

/**
 * Small questions rules keep asking about nodes, answered in one place.
 */
final class Code
{
    public static function funcName(Expr\FuncCall $call): ?string
    {
        return $call->name instanceof Name ? strtolower(ltrim($call->name->toString(), '\\')) : null;
    }

    public static function methodName(Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall $call): ?string
    {
        return $call->name instanceof Identifier ? $call->name->toLowerString() : null;
    }

    /**
     * The method name as written, for messages.
     */
    public static function methodLabel(Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall $call): string
    {
        return $call->name instanceof Identifier ? $call->name->toString() : '(dynamic)';
    }

    public static function propertyName(Expr\PropertyFetch|Expr\NullsafePropertyFetch $fetch): ?string
    {
        return $fetch->name instanceof Identifier ? $fetch->name->toString() : null;
    }

    public static function variableName(Node $node): ?string
    {
        return $node instanceof Expr\Variable && is_string($node->name) ? $node->name : null;
    }

    /**
     * Fully qualified class name after name resolution, without the leading slash.
     */
    public static function className(Node $class): ?string
    {
        return $class instanceof Name ? ltrim($class->toString(), '\\') : null;
    }

    public static function shortClassName(Node $class): ?string
    {
        $name = self::className($class);

        if ($name === null) {
            return null;
        }

        $position = strrpos($name, '\\');

        return $position === false ? $name : substr($name, $position + 1);
    }

    /**
     * The name as written in the file, before "use" imports were applied.
     */
    public static function writtenClassName(Node $class): ?string
    {
        if (! $class instanceof Name) {
            return null;
        }

        $original = $class->getAttribute('originalName');

        return ltrim(($original instanceof Name ? $original : $class)->toString(), '\\');
    }

    /**
     * Value arguments of a call, with first class callable syntax filtered out.
     *
     * @return list<Arg>
     */
    public static function args(Expr\CallLike $call): array
    {
        if ($call->isFirstClassCallable()) {
            return [];
        }

        return array_values(array_filter($call->getArgs(), fn (Arg $arg): bool => ! $arg->unpack));
    }

    public static function arg(Expr\CallLike $call, int $position, ?string $name = null): ?Expr
    {
        $args = self::args($call);

        if ($name !== null) {
            foreach ($args as $arg) {
                if ($arg->name !== null && $arg->name->toString() === $name) {
                    return $arg->value;
                }
            }
        }

        $positional = array_values(array_filter($args, fn (Arg $arg): bool => $arg->name === null));

        return isset($positional[$position]) ? $positional[$position]->value : null;
    }

    public static function stringValue(?Node $node): ?string
    {
        if ($node instanceof Scalar\String_) {
            return $node->value;
        }

        if ($node instanceof Scalar\Int_ || $node instanceof Scalar\Float_) {
            return (string) $node->value;
        }

        if ($node instanceof Expr\BinaryOp\Concat) {
            $left = self::stringValue($node->left);
            $right = self::stringValue($node->right);

            return $left !== null && $right !== null ? $left.$right : null;
        }

        return null;
    }

    public static function isTrue(?Node $node): bool
    {
        return $node instanceof Expr\ConstFetch && $node->name->toLowerString() === 'true'
            || $node instanceof Scalar\Int_ && $node->value === 1;
    }

    public static function isFalse(?Node $node): bool
    {
        return $node instanceof Expr\ConstFetch && $node->name->toLowerString() === 'false'
            || $node instanceof Scalar\Int_ && $node->value === 0;
    }

    public static function isNull(?Node $node): bool
    {
        return $node instanceof Expr\ConstFetch && $node->name->toLowerString() === 'null';
    }

    /**
     * True for code that cannot carry data from outside: literals, constants
     * and arrays or concatenations made only of those.
     */
    public static function isConstant(?Node $node): bool
    {
        return match (true) {
            $node === null => true,
            $node instanceof Scalar\String_, $node instanceof Scalar\Int_, $node instanceof Scalar\Float_,
            $node instanceof Scalar\MagicConst, $node instanceof Expr\ConstFetch, $node instanceof Expr\ClassConstFetch => true,
            $node instanceof Expr\BinaryOp\Concat => self::isConstant($node->left) && self::isConstant($node->right),
            $node instanceof Expr\Array_ => array_reduce(
                $node->items,
                fn (bool $carry, ?ArrayItem $item): bool => $carry && ($item === null || self::isConstant($item->key) && self::isConstant($item->value)),
                true,
            ),
            $node instanceof Scalar\InterpolatedString => false,
            default => false,
        };
    }

    public static function arrayKey(ArrayItem $item): ?string
    {
        if ($item->key instanceof Scalar\String_) {
            return $item->key->value;
        }

        if ($item->key instanceof Expr\ConstFetch) {
            return $item->key->name->toString();
        }

        return null;
    }

    /**
     * Value of a string key in an array literal.
     */
    public static function arrayValue(Expr\Array_ $array, string $key): ?Expr
    {
        foreach ($array->items as $item) {
            if ($item !== null && self::arrayKey($item) === $key) {
                return $item->value;
            }
        }

        return null;
    }

    /**
     * Follows ->foo()->bar() and Foo::bar() chains down to the first expression.
     */
    public static function chainRoot(Expr $expr): Expr
    {
        while (true) {
            if ($expr instanceof Expr\MethodCall || $expr instanceof Expr\NullsafeMethodCall
                || $expr instanceof Expr\PropertyFetch || $expr instanceof Expr\NullsafePropertyFetch) {
                $expr = $expr->var;

                continue;
            }

            return $expr;
        }
    }

    /**
     * Calls in a chain, outermost first, as [lowercase name, call node].
     *
     * @return list<array{string, Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall}>
     */
    public static function chainCalls(Expr $expr): array
    {
        $calls = [];

        while (true) {
            if ($expr instanceof Expr\MethodCall || $expr instanceof Expr\NullsafeMethodCall) {
                $name = self::methodName($expr);
                if ($name !== null) {
                    $calls[] = [$name, $expr];
                }
                $expr = $expr->var;

                continue;
            }

            if ($expr instanceof Expr\StaticCall) {
                $name = self::methodName($expr);
                if ($name !== null) {
                    $calls[] = [$name, $expr];
                }
            }

            return $calls;
        }
    }

    /**
     * Nearest enclosing node of one of the given classes, via the parent links
     * set while parsing.
     *
     * @template T of Node
     *
     * @param  class-string<T>  ...$classes
     * @return T|null
     */
    public static function closest(Node $node, string ...$classes): ?Node
    {
        $current = $node->getAttribute('parent');

        while ($current instanceof Node) {
            foreach ($classes as $class) {
                if ($current instanceof $class) {
                    return $current;
                }
            }

            $current = $current->getAttribute('parent');
        }

        return null;
    }
}
