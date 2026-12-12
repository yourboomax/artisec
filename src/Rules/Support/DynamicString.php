<?php

namespace Yourboomax\SecurityScanner\Rules\Support;

use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use Yourboomax\SecurityScanner\Php\Code;

/**
 * Looks inside strings built from pieces, for the pieces that are not literals.
 */
final class DynamicString
{
    /** Pieces that are numbers or come from the framework itself. */
    private const SAFE_FUNCTIONS = [
        'intval', 'floatval', 'count', 'implode', 'join', 'array_fill', 'str_repeat', 'config', 'now', 'date',
        'trans', '__', 'array_keys', 'count', 'max', 'min', 'abs', 'round', 'is_null', 'sprintf',
    ];

    private const SAFE_METHODS = [
        'gettable', 'getkeyname', 'getqualifiedkeyname', 'getforeignkey', 'getconnectionname', 'gettableprefix',
        'wrap', 'wraptable', 'getgrammar', 'getmorphclass', 'getcreatedatcolumn', 'getupdatedatcolumn',
        'getdeletedatcolumn', 'getqualifieddeletedatcolumn', 'qualifycolumn', 'getrelatedkeyname', 'getdriver',
        'getdrivername', 'quote', 'count', 'tosql', 'getquery', 'getbindings', 'format', 'todatestring',
        'todatetimestring', 'getkey', 'id',
    ];

    /**
     * Interpolated or concatenated pieces that are neither literals nor
     * obviously safe values. Empty when the string is fully static or built
     * only from safe pieces.
     *
     * @param  (callable(Expr): bool)|null  $isConstant  Knows which variables hold constants.
     * @return list<Expr>
     */
    public static function unsafeParts(Expr $expr, ?callable $isConstant = null): array
    {
        $parts = [];
        self::collect($expr, $parts);

        return array_values(array_filter($parts, fn (Expr $part): bool => ! self::isSafe($part) && ($isConstant === null || ! $isConstant($part))));
    }

    /**
     * @param  list<Expr>  $parts
     */
    private static function collect(Expr $expr, array &$parts): void
    {
        if ($expr instanceof Expr\BinaryOp\Concat) {
            self::collect($expr->left, $parts);
            self::collect($expr->right, $parts);

            return;
        }

        if ($expr instanceof Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr) {
                    $parts[] = $part;
                }
            }

            return;
        }

        if ($expr instanceof Expr\FuncCall && in_array(Code::funcName($expr), ['sprintf', 'vsprintf'], true)) {
            foreach (array_slice(Code::args($expr), 1) as $arg) {
                $parts[] = $arg->value;
            }

            return;
        }

        if (! Code::isConstant($expr)) {
            $parts[] = $expr;
        }
    }

    /**
     * Only pieces glued into a string count, a lone variable is not "built".
     */
    public static function isBuilt(Expr $expr): bool
    {
        return $expr instanceof Expr\BinaryOp\Concat || $expr instanceof Scalar\InterpolatedString
            || ($expr instanceof Expr\FuncCall && in_array(Code::funcName($expr), ['sprintf', 'vsprintf'], true));
    }

    private static function isSafe(Expr $part): bool
    {
        if (Code::isConstant($part) || $part instanceof Expr\Cast\Int_ || $part instanceof Expr\Cast\Double
            || $part instanceof Expr\BinaryOp\Plus || $part instanceof Expr\BinaryOp\Minus || $part instanceof Expr\BinaryOp\Mul) {
            return true;
        }

        if ($part instanceof Expr\FuncCall) {
            return in_array(Code::funcName($part), [...self::SAFE_FUNCTIONS, 'escapeshellarg', 'escapeshellcmd', 'storage_path', 'base_path', 'public_path', 'resource_path', 'app_path', 'database_path'], true);
        }

        if ($part instanceof Expr\MethodCall || $part instanceof Expr\StaticCall || $part instanceof Expr\NullsafeMethodCall) {
            return in_array(Code::methodName($part), self::SAFE_METHODS, true);
        }

        // $this->table and friends are set by the class itself. Public
        // Livewire properties are input, but the taint check catches those.
        if ($part instanceof Expr\PropertyFetch && Code::variableName($part->var) === 'this') {
            return true;
        }

        if ($part instanceof Expr\StaticPropertyFetch) {
            return true;
        }

        // $user->id, $order->customer_id: keys are numbers by convention.
        if ($part instanceof Expr\PropertyFetch || $part instanceof Expr\NullsafePropertyFetch) {
            $name = (string) Code::propertyName($part);

            return $name === 'id' || str_ends_with($name, '_id') || str_ends_with($name, 'Id');
        }

        return false;
    }
}
