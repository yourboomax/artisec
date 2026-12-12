<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Severity;

final class CorsWildcardCredentialsRule extends AbstractPhpRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'cors-wildcard-credentials',
            title: 'CORS allows any origin with credentials',
            summary: 'config/cors.php allows every origin and also supports credentials. Laravel then echoes back whatever Origin the browser sends, so any website can make logged in requests to your API and read the answers.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 942,
            cweTitle: 'Permissive Cross-domain Policy with Untrusted Domains',
            owasp: Owasp::A02,
            fix: 'List your front end origins in allowed_origins (for example from an env variable), or set supports_credentials to false for a public API.',
        );
    }

    public function appliesTo(SourceFile $file): bool
    {
        return $file->relativePath === 'config/cors.php';
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Node\Stmt\Return_ || ! $node->expr instanceof Expr\Array_) {
            return;
        }

        $config = $node->expr;
        $credentials = $this->value(Code::arrayValue($config, 'supports_credentials'));

        if (! Code::isTrue($credentials)) {
            return;
        }

        foreach (['allowed_origins', 'allowed_origins_patterns'] as $key) {
            $origins = Code::arrayValue($config, $key);

            if (! $origins instanceof Expr\Array_) {
                continue;
            }

            foreach ($origins->items as $item) {
                $origin = $item !== null ? Code::stringValue($this->value($item->value)) : null;

                if ($origin !== null && in_array(trim($origin), ['*', '.*', '/.*/', '#.*#', '^.*$', '/^.*$/'], true)) {
                    $context->report(
                        $this,
                        $item,
                        sprintf('%s allows every origin while supports_credentials is true. Any site can send logged in requests and read the responses.', $key),
                        confidence: $item->value instanceof Expr\FuncCall ? Confidence::Medium : Confidence::High,
                    );

                    return;
                }
            }
        }
    }

    private function value(?Expr $value): ?Expr
    {
        if ($value instanceof Expr\FuncCall && Code::funcName($value) === 'env') {
            return Code::arg($value, 1);
        }

        if ($value instanceof Expr\Cast\Bool_) {
            return $this->value($value->expr);
        }

        return $value;
    }
}
