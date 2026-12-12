<?php

namespace Yourboomax\SecurityScanner\Project;

/**
 * A dotenv file read line by line, without loading it into the environment.
 */
final class EnvFile
{
    /**
     * @param  array<string, array{value: string, line: int}>  $entries
     */
    private function __construct(
        public readonly string $relativePath,
        private readonly array $entries,
    ) {}

    public static function parse(string $relativePath, string $contents): self
    {
        $entries = [];
        $lines = preg_split('/\r\n|\r|\n/', $contents) ?: [];

        foreach ($lines as $index => $line) {
            if (! preg_match('/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$/', $line, $match)) {
                continue;
            }

            $entries[$match[1]] = ['value' => self::value($match[2]), 'line' => $index + 1];
        }

        return new self($relativePath, $entries);
    }

    public function has(string $key): bool
    {
        return isset($this->entries[$key]);
    }

    public function get(string $key): ?string
    {
        return $this->entries[$key]['value'] ?? null;
    }

    public function line(string $key): int
    {
        return $this->entries[$key]['line'] ?? 1;
    }

    /**
     * @return array<string, array{value: string, line: int}>
     */
    public function entries(): array
    {
        return $this->entries;
    }

    public function isTrue(string $key): bool
    {
        return in_array(strtolower((string) $this->get($key)), ['true', '1', 'on', 'yes', '(true)'], true);
    }

    public function isFalse(string $key): bool
    {
        return in_array(strtolower((string) $this->get($key)), ['false', '0', 'off', 'no', '(false)'], true);
    }

    public function name(): string
    {
        return basename($this->relativePath);
    }

    /**
     * Templates that are meant to be committed and copied.
     */
    public function isTemplate(): bool
    {
        return array_intersect($this->nameParts(), ['example', 'sample', 'dist', 'template', 'default', 'defaults', 'complete']) !== [];
    }

    /**
     * Files for local tools, containers and test runs, where debug settings
     * and throwaway keys are expected: .env.testing, .env.dusk.local,
     * .env.dev.docker, .env.unit-tests and the like.
     */
    public function isDevelopmentOnly(): bool
    {
        return ! $this->isProductionNamed() && array_intersect($this->nameParts(), [
            'testing', 'test', 'tests', 'dusk', 'local', 'ci', 'development', 'dev', 'docker', 'unit', 'e2e',
            'phpunit', 'pest', 'cypress', 'playwright', 'sail', 'lando', 'ddev', 'homestead', 'gitpod', 'codespaces',
        ]) !== [];
    }

    /**
     * Words in the file name after ".env": ".env.dusk.local" gives dusk and local.
     *
     * @return list<string>
     */
    private function nameParts(): array
    {
        return array_values(array_filter(preg_split('/[.\-_]+/', strtolower(substr($this->name(), 4))) ?: []));
    }

    public function isProductionNamed(): bool
    {
        return (bool) preg_match('/^\.env\.(production|prod|live|staging|stage)$/i', $this->name());
    }

    /**
     * A real environment: .env itself or a production or staging file.
     * Backups such as .env.bak and .env.old count too, they are copies of one.
     */
    public function isRealEnvironment(): bool
    {
        return $this->name() === '.env' || $this->isProductionNamed()
            || (bool) preg_match('/^\.env\.(bak|backup|old|orig|save|swp|copy|\d+)$/i', $this->name());
    }

    /**
     * Named for production, or a plain .env that says it is production.
     */
    public function isProduction(): bool
    {
        return $this->isProductionNamed()
            || (! $this->isTemplate() && ! $this->isDevelopmentOnly()
                && in_array(strtolower((string) $this->get('APP_ENV')), ['production', 'prod', 'live'], true));
    }

    private static function value(string $raw): string
    {
        $raw = trim($raw);

        if ($raw === '') {
            return '';
        }

        $quote = $raw[0];

        if ($quote === '"' || $quote === "'") {
            $end = strpos($raw, $quote, 1);

            return $end === false ? substr($raw, 1) : substr($raw, 1, $end - 1);
        }

        // An unquoted value ends where a " #" comment starts.
        $comment = preg_split('/\s+#/', $raw, 2);

        return trim($comment[0] ?? '');
    }
}
