<?php

namespace Yourboomax\SecurityScanner;

/**
 * Known findings to accept for now, so CI only fails on new ones.
 */
final class Baseline
{
    /**
     * @param  array<string, int>  $counts  fingerprint => how many times it may occur
     */
    public function __construct(private readonly array $counts) {}

    public static function load(string $path): self
    {
        if (! is_file($path)) {
            throw new \RuntimeException(sprintf('Baseline file "%s" does not exist.', $path));
        }

        $data = json_decode((string) file_get_contents($path), true);

        if (! is_array($data) || ! isset($data['findings']) || ! is_array($data['findings'])) {
            throw new \RuntimeException(sprintf('Baseline file "%s" is not a %s baseline.', $path, Brand::NAME));
        }

        $counts = [];
        foreach ($data['findings'] as $entry) {
            if (is_array($entry) && isset($entry['fingerprint'])) {
                $fingerprint = (string) $entry['fingerprint'];
                $counts[$fingerprint] = ($counts[$fingerprint] ?? 0) + 1;
            }
        }

        return new self($counts);
    }

    /**
     * @param  list<Finding>  $findings
     */
    public static function write(string $path, array $findings): void
    {
        $entries = array_map(fn (Finding $finding): array => [
            'rule' => $finding->rule->id,
            'file' => $finding->file,
            'line' => $finding->line,
            'message' => $finding->message,
            'fingerprint' => $finding->fingerprint(),
        ], $findings);

        $json = json_encode([
            'tool' => Brand::NAME,
            'version' => 1,
            'findings' => $entries,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        if (@file_put_contents($path, $json."\n") === false) {
            throw new \RuntimeException(sprintf('Could not write the baseline to "%s".', $path));
        }
    }

    /**
     * @param  list<Finding>  $findings
     * @return array{list<Finding>, int} findings still reported, and how many the baseline absorbed
     */
    public function filter(array $findings): array
    {
        $remaining = $this->counts;
        $kept = [];
        $absorbed = 0;

        foreach ($findings as $finding) {
            $fingerprint = $finding->fingerprint();

            if (($remaining[$fingerprint] ?? 0) > 0) {
                $remaining[$fingerprint]--;
                $absorbed++;

                continue;
            }

            $kept[] = $finding;
        }

        return [$kept, $absorbed];
    }
}
