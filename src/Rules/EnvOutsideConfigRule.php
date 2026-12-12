<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Severity;

final class EnvOutsideConfigRule extends AbstractPhpRule implements BladeRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'env-outside-config',
            title: 'env() used outside config files',
            summary: 'After "php artisan config:cache" Laravel stops reading .env, so env() outside config/ returns null in production. A null secret or flag can quietly switch a check off, such as a webhook signature compared against null.',
            severity: Severity::Low,
            confidence: Confidence::High,
            cwe: 636,
            cweTitle: "Not Failing Securely ('Failing Open')",
            owasp: Owasp::A10,
            fix: 'Read the variable once in a config file (\'secret\' => env(\'WEBHOOK_SECRET\')) and use config(\'services.webhook.secret\') everywhere else.',
        );
    }

    public function appliesTo(SourceFile $file): bool
    {
        // Some apps move config/ (BookStack keeps it in app/Config).
        $inConfigFolder = (bool) preg_match('#(^|/)config/#i', $file->relativePath);

        return ! $file->isBlade() && ! $inConfigFolder && ! $file->isUnder('bootstrap') && $file->relativePath !== 'server.php';
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if ($node instanceof Expr\FuncCall && Code::funcName($node) === 'env' && ! $this->inConfigArray($node)) {
            $context->report($this, $node, $this->message(Code::stringValue(Code::arg($node, 0))));
        }
    }

    public function checkBlade(SourceFile $file, FindingCollector $findings): void
    {
        $content = BladeUnescapedOutputRule::withoutComments($file->contents());

        if (! preg_match_all('/(?<![\w$>:@])\\\\?env\s*\(\s*([\'"])([A-Za-z0-9_]+)\1/', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return;
        }

        foreach ($matches as $match) {
            $findings->report($this, $file->relativePath, $file->lineAt($match[0][1]), $this->message($match[2][0]));
        }
    }

    /**
     * A file that only returns an array is a config file wherever it lives.
     */
    private function inConfigArray(Node $node): bool
    {
        $return = Code::closest($node, Node\Stmt\Return_::class, Node\FunctionLike::class);

        return $return instanceof Node\Stmt\Return_ && $return->getAttribute('parent') === null && $return->expr instanceof Expr\Array_;
    }

    private function message(?string $variable): string
    {
        return sprintf(
            'env(%s) outside config/ returns null once the config is cached.',
            $variable !== null ? "'".$variable."'" : '...',
        );
    }
}
