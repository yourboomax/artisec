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

final class UploadMissingValidationRule extends AbstractPhpRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'upload-missing-validation',
            title: 'File upload without type or size validation',
            summary: 'A validation rule accepts a file but does not limit its type (mimes, mimetypes, extensions) or its size (max), so users can upload HTML, SVG with scripts, PHP or huge files.',
            severity: Severity::Medium,
            confidence: Confidence::High,
            cwe: 434,
            cweTitle: 'Unrestricted Upload of File with Dangerous Type',
            owasp: Owasp::A06,
            fix: 'Add both limits: "required|file|mimes:pdf,jpg,png|max:2048", or File::types(["pdf", "jpg"])->max(2048).',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        $rules = $this->rulesArray($node, $context);

        if ($rules !== null) {
            $this->checkRules($rules, $context);
        }
    }

    private function checkRules(Expr\Array_ $rules, PhpContext $context): void
    {
        foreach ($rules->items as $item) {
            // Some apps group rule sets by action: ['create' => ['image' => ...]].
            if ($item !== null && $item->value instanceof Expr\Array_ && $this->isRuleSet($item->value)) {
                $this->checkRules($item->value, $context);

                continue;
            }

            $field = $item !== null ? Code::arrayKey($item) : null;

            if ($item === null || $field === null) {
                continue;
            }

            if ($this->hasUnknownParts($item->value)) {
                continue;
            }

            $tokens = $this->tokens($item->value);
            $isFile = array_intersect($tokens, ['file', 'image', 'file-object']) !== [];
            $hasType = $this->any($tokens, ['image', 'type-object']) || $this->anyPrefix($tokens, ['mimes:', 'mimetypes:', 'extensions:']);
            $hasSize = $this->any($tokens, ['size-object']) || $this->anyPrefix($tokens, ['max:', 'size:', 'between:']);

            if (! $isFile && ! $this->anyPrefix($tokens, ['mimes:', 'mimetypes:'])) {
                continue;
            }

            if ($isFile && ! $hasType) {
                $context->report($this, $item, sprintf('Upload field "%s" accepts any file type. HTML, SVG or PHP files can be uploaded.', $field));
            } elseif (! $hasSize && ! in_array('default-object', $tokens, true)) {
                $context->report(
                    $this,
                    $item,
                    sprintf('Upload field "%s" has no max size, only PHP\'s upload_max_filesize limits it.', $field),
                    severity: Severity::Low,
                    confidence: Confidence::Medium,
                );
            }
        }
    }

    /**
     * Finds arrays of validation rules: FormRequest::rules(), validate()
     * calls and Validator::make().
     */
    private function rulesArray(Node $node, PhpContext $context): ?Expr\Array_
    {
        if ($node instanceof Stmt\Return_ && $node->expr instanceof Expr\Array_) {
            $function = $context->function();

            return $function instanceof Stmt\ClassMethod && $function->name->toLowerString() === 'rules' ? $node->expr : null;
        }

        $rules = null;

        if ($node instanceof Expr\MethodCall && in_array(Code::methodName($node), ['validate', 'validatewithbag'], true)) {
            $rules = $context->isRequestObject($node->var) ? Code::arg($node, Code::methodName($node) === 'validatewithbag' ? 1 : 0) : Code::arg($node, 1);
        } elseif ($node instanceof Expr\StaticCall && Code::methodName($node) === 'make' && $context->isFacade($node->class, 'Validator')) {
            $rules = Code::arg($node, 1);
        } elseif ($node instanceof Expr\FuncCall && Code::funcName($node) === 'validator') {
            $rules = Code::arg($node, 1);
        }

        return $rules instanceof Expr\Array_ ? $rules : null;
    }

    /**
     * Rule names in a rule definition, with File rule objects turned into
     * file-object, type-object and size-object markers.
     *
     * @return list<string>
     */
    private function tokens(Expr $value): array
    {
        if ($value instanceof Expr\Array_) {
            $tokens = [];
            foreach ($value->items as $item) {
                if ($item !== null) {
                    array_push($tokens, ...$this->tokens($item->value));
                }
            }

            return $tokens;
        }

        $string = Code::stringValue($value);

        if ($string !== null) {
            return array_map(fn (string $rule): string => strtolower(trim($rule)), explode('|', $string));
        }

        $calls = Code::chainCalls($value);
        $root = $calls === [] ? null : $calls[array_key_last($calls)][1];

        $isFileRule = $root instanceof Expr\StaticCall && (
            Code::shortClassName($root->class) === 'File'
            || (Code::shortClassName($root->class) === 'Rule' && in_array(Code::methodName($root), ['file', 'imagefile'], true))
        );

        if ($isFileRule) {
            $tokens = ['file-object'];
            foreach ($calls as [$name]) {
                $tokens[] = match ($name) {
                    'types', 'image', 'imagefile', 'extensions' => 'type-object',
                    'max', 'min', 'between', 'size' => 'size-object',
                    'default' => 'default-object',
                    default => $name,
                };
            }

            // File::image() limits the type by itself.
            return $tokens;
        }

        return [];
    }

    private function isRuleSet(Expr\Array_ $value): bool
    {
        foreach ($value->items as $item) {
            if ($item !== null && Code::arrayKey($item) !== null) {
                return true;
            }
        }

        return false;
    }

    /**
     * Rules built from spreads, variables, method calls or custom rule
     * objects may well restrict the type, so the rule stays quiet.
     */
    private function hasUnknownParts(Expr $value): bool
    {
        if (! $value instanceof Expr\Array_) {
            return ! Code::isConstant($value) && ! $value instanceof Expr\MethodCall && ! $value instanceof Expr\StaticCall;
        }

        foreach ($value->items as $item) {
            if ($item === null) {
                continue;
            }

            if ($item->unpack || $item->value instanceof Expr\Variable || $item->value instanceof Expr\New_
                || ($item->value instanceof Expr\MethodCall && Code::variableName(Code::chainRoot($item->value)) === 'this')
                || $item->value instanceof Expr\Closure || $item->value instanceof Expr\ArrowFunction) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  list<string>  $tokens
     * @param  list<string>  $wanted
     */
    private function any(array $tokens, array $wanted): bool
    {
        return array_intersect($tokens, $wanted) !== [];
    }

    /**
     * @param  list<string>  $tokens
     * @param  list<string>  $prefixes
     */
    private function anyPrefix(array $tokens, array $prefixes): bool
    {
        foreach ($tokens as $token) {
            foreach ($prefixes as $prefix) {
                if (str_starts_with($token, $prefix)) {
                    return true;
                }
            }
        }

        return false;
    }
}
