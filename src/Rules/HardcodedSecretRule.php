<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\EnvFile;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Rules\Support\Names;
use Yourboomax\SecurityScanner\Rules\Support\SecretValue;
use Yourboomax\SecurityScanner\Severity;

final class HardcodedSecretRule extends AbstractPhpRule implements ProjectRule
{
    /** HTTP client methods whose arguments are credentials, by position. */
    private const AUTH_METHODS = ['withtoken' => 0, 'withbasicauth' => 1, 'withdigestauth' => 1];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'hardcoded-secret',
            title: 'Hardcoded secret',
            summary: 'An API key, password or token is written into code, config or a committed env template. Everyone with access to the repository, its history or a leaked copy can use it.',
            severity: Severity::High,
            confidence: Confidence::Medium,
            cwe: 798,
            cweTitle: 'Use of Hard-coded Credentials',
            owasp: Owasp::A07,
            fix: 'Rotate the secret first, it is already exposed. Then read it from .env through a config file (env() only inside config/) and keep .env out of git.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Scalar\String_) {
            return;
        }

        $token = SecretValue::knownToken($node->value);
        $parent = $node->getAttribute('parent');

        // Form placeholders and examples show the format on purpose.
        if ($parent instanceof Node\ArrayItem && in_array(Code::arrayKey($parent), ['placeholder', 'example', 'hint', 'help', 'sample', 'description'], true)) {
            return;
        }

        if ($token !== null) {
            $context->report($this, $node, sprintf('A %s is hardcoded here.', $token), confidence: Confidence::High);

            return;
        }

        // Seeders and factories are full of demo passwords for local data.
        if ($context->isDatabaseScript() || $context->file->isUnder('lang') || $context->file->isUnder('resources/lang') || ! SecretValue::looksReal($node->value)) {
            return;
        }

        $name = $this->credentialName($node);

        if ($name !== null) {
            $context->report(
                $this,
                $node,
                sprintf('"%s" is set to a hardcoded value (%s).', $name, $this->masked($node->value)),
            );
        }
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        foreach ($project->envFiles() as $env) {
            // A real .env is where secrets belong. Committing it is reported
            // by env-file-committed.
            if (! $env->isTemplate()) {
                continue;
            }

            $this->checkTemplate($env, $findings);
        }
    }

    private function checkTemplate(EnvFile $env, FindingCollector $findings): void
    {
        foreach ($env->entries() as $key => $entry) {
            // APP_KEY in a template has its own rule.
            if ($key === 'APP_KEY' || $entry['value'] === '') {
                continue;
            }

            $token = SecretValue::knownToken($entry['value']);

            if ($token !== null) {
                $findings->report($this, $env->relativePath, $entry['line'], sprintf('%s in %s holds a %s. Templates are committed and copied to every install.', $key, $env->name(), $token), confidence: Confidence::High);

                continue;
            }

            if (SecretValue::isSecretName($key) && SecretValue::looksReal($entry['value'])) {
                $findings->report(
                    $this,
                    $env->relativePath,
                    $entry['line'],
                    sprintf('%s in %s has a real looking value (%s). Templates are committed and copied to every install.', $key, $env->name(), $this->masked($entry['value'])),
                    fix: 'Leave secret values empty in env templates and document where to get them.',
                );
            }
        }
    }

    private function credentialName(Scalar\String_ $node): ?string
    {
        $parent = $node->getAttribute('parent');

        if ($parent instanceof Node\Arg) {
            $call = $parent->getAttribute('parent');

            // env('NAME', 'default'): the variable name says what the default is.
            if ($call instanceof Expr\FuncCall && Code::funcName($call) === 'env' && Code::arg($call, 1) === $node) {
                $variable = Code::stringValue(Code::arg($call, 0));

                return $variable !== null && SecretValue::isSecretName($variable) ? $variable : null;
            }

            if ($call instanceof Expr\MethodCall) {
                $method = Code::methodName($call);

                if ($method !== null && isset(self::AUTH_METHODS[$method]) && Code::arg($call, self::AUTH_METHODS[$method]) === $node) {
                    return '->'.$method.'()';
                }
            }
        }

        $name = Names::directlyStoredAs($node);

        return $name !== null && SecretValue::isSecretName($name) ? $name : null;
    }

    private function masked(string $value): string
    {
        return substr($value, 0, 3).str_repeat('*', min(8, max(3, strlen($value) - 3)));
    }
}
