<?php

namespace Yourboomax\SecurityScanner\Rules\Support;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use Yourboomax\SecurityScanner\Php\Code;

final class UrlTarget
{
    /** Helpers that return a URL or path whose host the app controls. */
    private const FIXED_BASE_FUNCTIONS = [
        'config', 'url', 'route', 'action', 'asset', 'secure_url', 'secure_asset', 'env', 'storage_path', 'base_path',
        'public_path', 'resource_path', 'app_path', 'database_path', 'sys_get_temp_dir', 'tempnam',
    ];

    /**
     * True when the start of a URL is fixed by the code, so user input can
     * only change the path or query and not the host.
     *
     * "https://api.example.com" followed by input is not fixed: input such as
     * "@evil.test" moves the request to another host. The literal has to
     * reach the slash after the host.
     *
     * @param  (callable(Expr): bool)|null  $isConstant  Knows which variables hold fixed values.
     */
    public static function hasFixedHost(Expr $url, ?callable $isConstant = null): bool
    {
        $leading = self::leading($url);

        // $base.'/users/'.$id where $base was set from config or a literal.
        if ($leading instanceof Expr\Variable && $leading !== $url && $isConstant !== null && $isConstant($leading)) {
            return true;
        }

        if ($leading instanceof Expr\FuncCall) {
            return in_array(Code::funcName($leading), self::FIXED_BASE_FUNCTIONS, true);
        }

        $text = match (true) {
            $leading instanceof Scalar\String_ => $leading->value,
            $leading instanceof Node\InterpolatedStringPart => $leading->value,
            default => null,
        };

        if ($text === null) {
            return false;
        }

        return (bool) preg_match('#^(?:[a-z][a-z0-9+.-]*:)?//[^/?\#@\\\\]+[/?\#]#i', $text)
            || (bool) preg_match('#^/[^/\\\\]#', $text);
    }

    private static function leading(Expr $expr): ?Node
    {
        while ($expr instanceof Expr\BinaryOp\Concat) {
            $expr = $expr->left;
        }

        if ($expr instanceof Scalar\InterpolatedString) {
            return $expr->parts[0] ?? null;
        }

        if ($expr instanceof Expr\FuncCall && in_array(Code::funcName($expr), ['sprintf', 'vsprintf'], true)) {
            $format = Code::arg($expr, 0);

            return $format instanceof Scalar\String_ ? $format : null;
        }

        return $expr;
    }
}
