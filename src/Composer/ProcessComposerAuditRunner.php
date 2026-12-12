<?php

namespace Yourboomax\SecurityScanner\Composer;

use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

final class ProcessComposerAuditRunner implements ComposerAuditRunner
{
    public function audit(string $root): array
    {
        $composer = (new ExecutableFinder)->find('composer') ?? (new ExecutableFinder)->find('composer.phar');

        if ($composer === null) {
            throw new ComposerAuditUnavailable('composer is not on PATH, so dependencies were not audited.');
        }

        // --no-plugins and --no-scripts: the scanned project may not be
        // trusted, and its Composer plugins would otherwise run here.
        $process = new Process(
            [$composer, 'audit', '--locked', '--format=json', '--no-interaction', '--no-plugins', '--no-scripts', '--working-dir='.$root],
            $root,
            ['COMPOSER_NO_INTERACTION' => '1'],
        );
        $process->setTimeout(120);

        try {
            $process->run();
        } catch (\Throwable $error) {
            throw new ComposerAuditUnavailable('composer audit did not finish: '.$error->getMessage());
        }

        // Exit code 1 only means advisories were found, the JSON is still there.
        $decoded = json_decode($process->getOutput(), true);

        if (! is_array($decoded)) {
            $reason = trim($process->getErrorOutput()) ?: 'no JSON output';

            throw new ComposerAuditUnavailable('composer audit failed: '.strtok($reason, "\n"));
        }

        return $decoded;
    }
}
