<?php

namespace Yourboomax\SecurityScanner\Project;

use Symfony\Component\Process\Process;

/**
 * Read only git questions about the scanned project. Every command gets an
 * argument list, never a shell string, because paths come from that project.
 */
class Git
{
    /** @var array<string, true>|null */
    private ?array $tracked = null;

    private ?bool $isRepository = null;

    public function __construct(private readonly string $root) {}

    public function isRepository(): bool
    {
        return $this->isRepository ??= $this->run(['rev-parse', '--is-inside-work-tree']) === 'true';
    }

    public function isTracked(string $relativePath): bool
    {
        if (! $this->isRepository()) {
            return false;
        }

        if ($this->tracked === null) {
            $output = $this->run(['ls-files', '-z']) ?? '';
            $this->tracked = array_fill_keys(array_filter(explode("\0", $output)), true);
        }

        return isset($this->tracked[$relativePath]);
    }

    public function isIgnored(string $relativePath): bool
    {
        if (! $this->isRepository()) {
            return false;
        }

        $process = new Process(['git', 'check-ignore', '-q', '--', $relativePath], $this->root);
        $process->run();

        return $process->getExitCode() === 0;
    }

    /**
     * @param  list<string>  $arguments
     */
    private function run(array $arguments): ?string
    {
        try {
            $process = new Process(['git', ...$arguments], $this->root);
            $process->setTimeout(30);
            $process->run();
        } catch (\Throwable) {
            return null;
        }

        return $process->isSuccessful() ? trim($process->getOutput()) : null;
    }
}
