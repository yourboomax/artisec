<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\EnvFile;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Rules\Support\SecretValue;
use Yourboomax\SecurityScanner\Severity;

final class AppKeyRule extends AbstractPhpRule implements ProjectRule
{
    /** Keys from old Laravel skeletons and tutorials, public for years. */
    // security-ignore hardcoded-secret -- public placeholder keys this rule looks for
    private const KNOWN_KEYS = ['SomeRandomString', 'SomeRandomKey', 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'app-key-weak',
            title: 'Missing, weak or shared APP_KEY',
            summary: 'APP_KEY signs and encrypts cookies, sessions and signed URLs. A missing, short, default or published key lets an attacker forge them, and on many Laravel versions a known key leads to remote code execution through unserialize.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 321,
            cweTitle: 'Use of Hard-coded Cryptographic Key',
            owasp: Owasp::A04,
            fix: 'Run "php artisan key:generate" on each server, keep the key only in that server\'s .env, and leave APP_KEY= empty in .env.example. If a key was ever committed, rotate it (Laravel 11+ supports APP_PREVIOUS_KEYS for a smooth switch).',
        );
    }

    public function appliesTo(SourceFile $file): bool
    {
        return $file->relativePath === 'config/app.php';
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if ($node instanceof Node\ArrayItem && Code::arrayKey($node) === 'key') {
            $value = $node->value;

            if ($value instanceof Expr\FuncCall && Code::funcName($value) === 'env') {
                $value = Code::arg($value, 1);
                $where = 'as the env() fallback';
            } else {
                $where = 'in config/app.php';
            }

            $key = Code::stringValue($value);

            if ($key !== null && $key !== '') {
                $context->report($this, $node, sprintf('The encryption key is hardcoded %s, so it is in git and shared by every install.', $where));
            }
        }
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        foreach ($project->envFiles() as $env) {
            if ($env->isDevelopmentOnly()) {
                continue;
            }

            $env->isTemplate() ? $this->checkTemplate($env, $findings) : $this->checkKey($env, $project, $findings);
        }
    }

    private function checkTemplate(EnvFile $env, FindingCollector $findings): void
    {
        $key = (string) $env->get('APP_KEY');

        // SomeRandomString and friends are placeholders in a template, the
        // problem is a real generated key that every install then shares.
        $generated = str_starts_with($key, 'base64:') || SecretValue::entropy($key) >= 4.0;

        if ($key !== '' && $generated && $this->bytes($key) >= 16 && ! in_array($key, self::KNOWN_KEYS, true)
            && ! preg_match('/^SomeRandom|example|change|your/i', $key)) {
            $findings->report(
                $this,
                $env->relativePath,
                $env->line('APP_KEY'),
                sprintf('%s ships a real APP_KEY. Every install copied from it shares the key, and anyone who reads the repository can forge cookies and signed URLs.', $env->name()),
                confidence: Confidence::Medium,
            );
        }
    }

    private function checkKey(EnvFile $env, Project $project, FindingCollector $findings): void
    {
        if (! $env->has('APP_KEY') || $env->get('APP_KEY') === '') {
            // A plain local .env without a key just fails loudly on boot.
            if ($env->isProduction()) {
                $findings->report($this, $env->relativePath, $env->line('APP_KEY'), sprintf('APP_KEY is missing or empty in %s.', $env->name()), Severity::Medium);
            }

            return;
        }

        $key = (string) $env->get('APP_KEY');
        $line = $env->line('APP_KEY');

        if (in_array($key, self::KNOWN_KEYS, true)) {
            $findings->report($this, $env->relativePath, $line, sprintf('APP_KEY in %s is a well known default value.', $env->name()), Severity::Critical);

            return;
        }

        $bytes = $this->bytes($key);

        if ($bytes < 16 || ($bytes < 32 && ! $this->isAes128($project))) {
            $findings->report($this, $env->relativePath, $line, sprintf('APP_KEY in %s is %d bytes. AES-256-CBC needs 32 random bytes.', $env->name(), $bytes));

            return;
        }

        if ($project->git->isTracked($env->relativePath)) {
            $findings->report($this, $env->relativePath, $line, sprintf('APP_KEY in %s is committed to git, so everyone with the repository has it.', $env->name()), Severity::Critical);
        }
    }

    private function bytes(string $key): int
    {
        if (str_starts_with($key, 'base64:')) {
            $decoded = base64_decode(substr($key, 7), true);

            return $decoded === false ? 0 : strlen($decoded);
        }

        return strlen($key);
    }

    private function isAes128(Project $project): bool
    {
        return str_contains(strtolower($project->file('config/app.php')?->contents() ?? ''), "'aes-128-");
    }
}
