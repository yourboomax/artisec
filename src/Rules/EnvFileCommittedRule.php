<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Project\EnvFile;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Rules\Support\SecretValue;
use Yourboomax\SecurityScanner\Severity;

final class EnvFileCommittedRule extends AbstractRule implements ProjectRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'env-file-committed',
            title: '.env file committed or exposed',
            summary: 'A real .env file is tracked by git, not ignored, or sits inside public/. Database passwords, APP_KEY and API keys then leak through the repository or straight from the web server.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 538,
            cweTitle: 'Insertion of Sensitive Information into Externally-Accessible File or Directory',
            owasp: Owasp::A01,
            fix: 'Run "git rm --cached .env", add .env to .gitignore and rotate every secret that was in it, since git history keeps the old copy. Never place env files inside public/.',
        );
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        foreach ($project->envFiles() as $env) {
            if (str_starts_with($env->relativePath, 'public/')) {
                $findings->report($this, $env->relativePath, 1, sprintf('%s is inside the web root and can be downloaded by anyone.', $env->relativePath), Severity::Critical);

                continue;
            }

            if ($env->isTemplate() || $env->isDevelopmentOnly()) {
                continue;
            }

            if ($project->git->isTracked($env->relativePath)) {
                $secrets = $this->secretKeys($env);

                // An oddly named committed file without secrets is most
                // likely documentation, such as a list of optional settings.
                if ($secrets === [] && ! $env->isRealEnvironment()) {
                    continue;
                }

                $findings->report(
                    $this,
                    $env->relativePath,
                    1,
                    $secrets === []
                        ? sprintf('%s is committed to git.', $env->name())
                        : sprintf('%s is committed to git with values for %s.', $env->name(), implode(', ', array_slice($secrets, 0, 4))),
                    $secrets === [] ? Severity::Medium : Severity::High,
                );

                continue;
            }

            if ($env->name() === '.env' && $project->git->isRepository() && ! $project->git->isIgnored($env->relativePath)) {
                $findings->report(
                    $this,
                    $env->relativePath,
                    1,
                    '.env is not in .gitignore, so the next "git add ." commits it.',
                    Severity::Medium,
                    fix: 'Add .env to .gitignore.',
                );
            }
        }
    }

    /**
     * @return list<string>
     */
    private function secretKeys(EnvFile $env): array
    {
        $keys = [];

        foreach ($env->entries() as $key => $entry) {
            $value = $entry['value'];
            $isSecret = $key === 'APP_KEY' ? strlen($value) >= 16 : SecretValue::isSecretName($key) && SecretValue::looksReal($value);

            if ($value !== '' && ($isSecret || SecretValue::knownToken($value) !== null)) {
                $keys[] = $key;
            }
        }

        return $keys;
    }
}
