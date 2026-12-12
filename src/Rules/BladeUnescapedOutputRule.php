<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Error;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Severity;

final class BladeUnescapedOutputRule extends AbstractRule implements BladeRule
{
    /** Helpers whose output is markup the framework builds, or already escaped. */
    private const SAFE_FUNCTIONS = [
        'csrf_field', 'method_field', 'e', 'htmlspecialchars', 'htmlentities', 'route', 'url', 'asset', 'secure_asset',
        'mix', 'config', 'vite', 'svg', 'csrf_token', 'number_format', 'intval', 'count', 'clean', 'purify',
    ];

    /** Translation helpers, safe unless they get replacements from variables. */
    private const TRANSLATION_FUNCTIONS = ['__', 'trans', 'trans_choice', 'lang'];

    /** Variables Blade components hand over, built by the framework. */
    private const SAFE_VARIABLES = ['slot', 'attributes', 'component', '__env', 'loop'];

    /** Methods that render framework markup (pagination links, HtmlString). */
    private const SAFE_METHODS = ['links', 'render', 'tohtml', 'withqueryString', 'appends', 'generate', 'merge', 'class', 'only', 'except', 'renderjs', 'display'];

    private const SAFE_CLASSES = ['Js', 'Vite', 'QrCode', 'NoCaptcha', 'Captcha', 'Html', 'Form', 'Purifier', 'Clean'];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'blade-unescaped-output',
            title: 'Unescaped Blade output',
            summary: '{!! !!} prints a value without HTML escaping. If the value holds user data, the browser runs any script in it (stored or reflected XSS).',
            severity: Severity::High,
            confidence: Confidence::Low,
            cwe: 79,
            cweTitle: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
            owasp: Owasp::A05,
            fix: 'Use {{ }} which escapes. For user written rich text, clean it with an HTML sanitizer (for example mews/purifier) before printing it with {!! !!}. For data in a script tag use @json or Js::from().',
        );
    }

    public function checkBlade(SourceFile $file, FindingCollector $findings): void
    {
        $content = self::withoutComments($file->contents());

        if (! preg_match_all('/(@)?\{!!\s*(.*?)\s*!!\}/s', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return;
        }

        foreach ($matches as $match) {
            if ($match[1][0] === '@') {
                continue;
            }

            $code = $match[2][0];
            $line = $file->lineAt($match[0][1]);
            $expr = $this->parse($code);
            $shown = mb_strlen($code) > 60 ? mb_substr($code, 0, 57).'...' : $code;

            if ($expr !== null && $this->isSafe($expr)) {
                continue;
            }

            if ($expr !== null && $this->readsRequest($expr) || $expr === null && preg_match('/\b(request\s*\(|old\s*\(|Request::|\$_(GET|POST|REQUEST|COOKIE))/', $code)) {
                $findings->report($this, $file->relativePath, $line, sprintf('{!! %s !!} prints user input from the request without escaping. This is reflected XSS.', $shown), Severity::High, Confidence::High);

                continue;
            }

            if ($expr instanceof Expr\FuncCall && Code::funcName($expr) === 'json_encode' && ! $this->escapesTags($expr)) {
                $findings->report(
                    $this,
                    $file->relativePath,
                    $line,
                    sprintf('{!! %s !!} does not escape "</script>" in strings, so data inside a script tag can break out of it.', $shown),
                    Severity::Medium,
                    Confidence::Low,
                    'Use @json($value) or {{ Js::from($value) }}, which escape for a script context.',
                );

                continue;
            }

            $findings->report(
                $this,
                $file->relativePath,
                $line,
                sprintf('{!! %s !!} prints without escaping. If this value can contain user data it is stored XSS.', $shown),
                Severity::Medium,
                Confidence::Low,
            );
        }
    }

    /**
     * Blanks out {{-- --}} comments but keeps line breaks, so offsets still
     * map to the right line.
     */
    public static function withoutComments(string $content): string
    {
        return preg_replace_callback('/\{\{--.*?--\}\}/s', fn (array $match): string => (string) preg_replace('/[^\n]/', ' ', $match[0]), $content) ?? $content;
    }

    private function parse(string $code): ?Expr
    {
        try {
            $statements = SourceFile::parser()->parse('<?php '.$code.';');
        } catch (Error) {
            return null;
        }

        $statement = $statements[0] ?? null;

        return $statement instanceof Stmt\Expression ? $statement->expr : null;
    }

    private function isSafe(Expr $expr): bool
    {
        if (Code::isConstant($expr)) {
            return true;
        }

        if ($expr instanceof Expr\Variable) {
            return in_array($expr->name, self::SAFE_VARIABLES, true);
        }

        if ($expr instanceof Expr\Ternary) {
            return ($expr->if === null || $this->isSafe($expr->if)) && $this->isSafe($expr->else);
        }

        if ($expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->isSafe($expr->left) && $this->isSafe($expr->right);
        }

        if ($expr instanceof Expr\FuncCall) {
            $name = Code::funcName($expr);

            if ($name === 'json_encode' && $this->escapesTags($expr)) {
                return true;
            }

            if ($name === 'nl2br') {
                $argument = Code::arg($expr, 0);

                return $argument !== null && $this->isSafe($argument);
            }

            if (in_array($name, self::TRANSLATION_FUNCTIONS, true)) {
                $replacements = Code::arg($expr, $name === 'trans_choice' ? 2 : 1);

                return $replacements === null || Code::isConstant($replacements);
            }

            return in_array($name, self::SAFE_FUNCTIONS, true);
        }

        if ($expr instanceof Expr\StaticCall) {
            return in_array(Code::shortClassName($expr->class), self::SAFE_CLASSES, true);
        }

        if ($expr instanceof Expr\MethodCall || $expr instanceof Expr\NullsafeMethodCall) {
            $root = Code::chainRoot($expr);

            if ($root instanceof Expr\Variable && in_array($root->name, self::SAFE_VARIABLES, true)) {
                return true;
            }

            if ($root instanceof Expr\StaticCall && in_array(Code::shortClassName($root->class), self::SAFE_CLASSES, true)) {
                return true;
            }

            return in_array(Code::methodName($expr), self::SAFE_METHODS, true);
        }

        return false;
    }

    /**
     * JSON_HEX_TAG turns < and > into \u003C and \u003E, so the output cannot
     * close a script tag.
     */
    private function escapesTags(Expr\FuncCall $call): bool
    {
        $flags = Code::arg($call, 1);
        $finder = new NodeFinder;

        return $flags !== null && $finder->findFirst($flags, fn (Node $node): bool => $node instanceof Expr\ConstFetch && $node->name->toString() === 'JSON_HEX_TAG') !== null;
    }

    private function readsRequest(Expr $expr): bool
    {
        $finder = new NodeFinder;
        $inputMethods = ['input', 'get', 'query', 'post', 'all', 'only', 'except', 'cookie', 'header', 'string', 'str', 'route', 'fullurl', 'url', 'path'];

        return $finder->findFirst($expr, function (Node $node) use ($inputMethods): bool {
            // request('q') and old('q') read input, request()->user() does not.
            if ($node instanceof Expr\FuncCall) {
                return Code::funcName($node) === 'old' || (Code::funcName($node) === 'request' && Code::args($node) !== []);
            }

            if ($node instanceof Expr\MethodCall && $node->var instanceof Expr\FuncCall && Code::funcName($node->var) === 'request') {
                return in_array(Code::methodName($node), $inputMethods, true);
            }

            if ($node instanceof Expr\PropertyFetch && $node->var instanceof Expr\FuncCall && Code::funcName($node->var) === 'request') {
                return true;
            }

            if ($node instanceof Expr\StaticCall) {
                return in_array(Code::shortClassName($node->class), ['Request', 'Input'], true) && in_array(Code::methodName($node), $inputMethods, true);
            }

            if ($node instanceof Expr\Variable) {
                return in_array($node->name, ['_GET', '_POST', '_REQUEST', '_COOKIE'], true);
            }

            return false;
        }) !== null;
    }
}
