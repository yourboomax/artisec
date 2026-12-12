<?php

namespace Yourboomax\SecurityScanner\Rules\Support;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeFinder;
use Yourboomax\SecurityScanner\Php\Code;

/**
 * The names a piece of code mentions: variables, properties, array keys and
 * request field names. Rules use them to guess what a value means.
 */
final class Names
{
    /**
     * @return list<string>
     */
    public static function mentionedIn(Expr $expr): array
    {
        $names = [];
        $finder = new NodeFinder;

        foreach ($finder->find($expr, fn (Node $node): bool => true) as $node) {
            $name = match (true) {
                $node instanceof Expr\Variable && is_string($node->name) => $node->name,
                $node instanceof Expr\PropertyFetch, $node instanceof Expr\NullsafePropertyFetch => Code::propertyName($node),
                $node instanceof Expr\ArrayDimFetch => Code::stringValue($node->dim),
                $node instanceof Expr\MethodCall && in_array(Code::methodName($node), ['input', 'get', 'post', 'string', 'str'], true) => Code::stringValue(Code::arg($node, 0)),
                $node instanceof Expr\FuncCall && Code::funcName($node) === 'request' => Code::stringValue(Code::arg($node, 0)),
                default => null,
            };

            if ($name !== null && $name !== '') {
                $names[] = $name;
            }
        }

        return $names;
    }

    /**
     * The name a value is stored under: the variable, property or array key
     * on the left of the assignment, or the function it is returned from.
     */
    public static function storedAs(Node $node): ?string
    {
        $current = $node;

        for ($depth = 0; $depth < 6; $depth++) {
            $parent = $current->getAttribute('parent');

            if (! $parent instanceof Node) {
                return null;
            }

            if ($parent instanceof Expr\Assign || $parent instanceof Expr\AssignOp) {
                return self::targetName($parent->var);
            }

            if ($parent instanceof Node\ArrayItem) {
                // The key itself is a name, not a value stored under one.
                return $parent->key === $current ? null : Code::arrayKey($parent);
            }

            if ($parent instanceof Node\PropertyItem) {
                return $parent->name->toString();
            }

            if ($parent instanceof Node\Const_) {
                return $parent->name->toString();
            }

            if ($parent instanceof Node\Param) {
                return Code::variableName($parent->var);
            }

            if ($parent instanceof Node\Stmt\Return_) {
                $function = Code::closest($parent, Node\Stmt\ClassMethod::class, Node\Stmt\Function_::class);

                return $function instanceof Node\Stmt\ClassMethod || $function instanceof Node\Stmt\Function_ ? $function->name->toString() : null;
            }

            if ($parent instanceof Node\Stmt) {
                return null;
            }

            $current = $parent;
        }

        return null;
    }

    /**
     * Like storedAs(), but only when the node is the stored value itself:
     * $secret = 'x', 'secret' => 'x', const SECRET = 'x'. Hashing wrappers
     * such as Hash::make('x') and bcrypt('x') are looked through.
     */
    public static function directlyStoredAs(Node $node): ?string
    {
        $parent = $node->getAttribute('parent');

        if ($parent instanceof Node\Arg) {
            $call = $parent->getAttribute('parent');
            $wrapper = $call instanceof Expr\FuncCall ? Code::funcName($call) : ($call instanceof Expr\StaticCall ? Code::methodName($call) : null);

            if (! in_array($wrapper, ['bcrypt', 'make', 'encrypt', 'encryptstring', 'password_hash'], true) || ! $call instanceof Node) {
                return null;
            }

            $node = $call;
            $parent = $call->getAttribute('parent');
        }

        return match (true) {
            $parent instanceof Expr\Assign && $parent->expr === $node => self::targetName($parent->var),
            $parent instanceof Node\ArrayItem && $parent->value === $node => Code::arrayKey($parent),
            $parent instanceof Node\PropertyItem, $parent instanceof Node\Const_ => $parent->name->toString(),
            $parent instanceof Node\Param => Code::variableName($parent->var),
            default => null,
        };
    }

    /**
     * "resetToken", "reset_token" and "RESET-TOKEN" all become ["reset", "token"].
     *
     * @return list<string>
     */
    public static function words(string $name): array
    {
        $spaced = preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', '_', $name) ?? $name;

        return array_values(array_filter(array_map('strtolower', preg_split('/[^A-Za-z0-9]+/', $spaced) ?: [])));
    }

    private static function targetName(Expr $target): ?string
    {
        return match (true) {
            $target instanceof Expr\Variable && is_string($target->name) => $target->name,
            $target instanceof Expr\PropertyFetch, $target instanceof Expr\NullsafePropertyFetch => Code::propertyName($target),
            $target instanceof Expr\StaticPropertyFetch && $target->name instanceof Node\VarLikeIdentifier => $target->name->toString(),
            $target instanceof Expr\ArrayDimFetch => Code::stringValue($target->dim) ?? self::targetName($target->var),
            default => null,
        };
    }
}
