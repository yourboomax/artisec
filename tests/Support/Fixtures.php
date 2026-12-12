<?php

namespace Yourboomax\SecurityScanner\Tests\Support;

use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Config\Config;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\Project\NoGit;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;
use Yourboomax\SecurityScanner\Scanner;
use Yourboomax\SecurityScanner\ScanResult;

/**
 * The fixture apps and their "expect: rule-id" markers.
 *
 * A marker sits on the line a rule must report: "// expect: sql-injection"
 * in PHP, "{{-- expect: ... --}}" in Blade and "# expect: ..." in env files.
 * JSON has no comments, so its expectations are listed in JSON_MARKERS.
 */
final class Fixtures
{
    /** @var array<string, list<array{string, string, string}>> fixture => [file, text on the line, rule] */
    private const JSON_MARKERS = [
        'vulnerable-app' => [
            ['composer.json', '"barryvdh/laravel-debugbar"', 'debug-tools-exposed'],
            ['composer.lock', '"name": "guzzlehttp/guzzle"', 'vulnerable-dependency'],
        ],
    ];

    /** @var array<string, ScanResult> */
    private static array $results = [];

    public static function path(string $fixture): string
    {
        return dirname(__DIR__).'/Fixtures/'.$fixture;
    }

    /**
     * Scanned once per test run, without git (the fixtures live inside this
     * repository) and with a fake composer audit.
     */
    public static function scan(string $fixture): ScanResult
    {
        return self::$results[$fixture] ??= (new Scanner(RuleRegistry::all(new FakeComposerAudit)))
            ->scan(new Project(self::path($fixture), new Config(minConfidence: Confidence::Low), new NoGit));
    }

    /**
     * @return list<string> "file:line" where the rule must report
     */
    public static function expected(string $fixture, ?string $rule = null): array
    {
        $expected = [];

        foreach (self::markers($fixture) as [$file, $line, $rules]) {
            foreach ($rules as $id) {
                if ($rule === null || $id === $rule) {
                    $expected[] = $file.':'.$line.($rule === null ? ' '.$id : '');
                }
            }
        }

        sort($expected);

        return array_values(array_unique($expected));
    }

    /**
     * @return list<string> "file:line" where the rule did report
     */
    public static function found(string $fixture, ?string $rule = null): array
    {
        $found = array_map(
            fn (Finding $finding): string => $finding->file.':'.$finding->line.($rule === null ? ' '.$finding->rule->id : ''),
            array_filter(self::scan($fixture)->findings, fn (Finding $finding): bool => $rule === null || $finding->rule->id === $rule),
        );

        sort($found);

        return array_values(array_unique($found));
    }

    /**
     * @return list<array{string, int, list<string>}>
     */
    private static function markers(string $fixture): array
    {
        $root = self::path($fixture);
        $markers = [];
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));

        foreach ($files as $file) {
            /** @var \SplFileInfo $file */
            $relative = substr($file->getPathname(), strlen($root) + 1);

            foreach (file($file->getPathname()) ?: [] as $index => $line) {
                if (preg_match('/expect:\s*([a-z0-9-]+(?:\s*,\s*[a-z0-9-]+)*)/', $line, $match)) {
                    $markers[] = [$relative, $index + 1, array_map('trim', explode(',', $match[1]))];
                }
            }
        }

        foreach (self::JSON_MARKERS[$fixture] ?? [] as [$file, $needle, $rule]) {
            foreach (file($root.'/'.$file) ?: [] as $index => $line) {
                if (str_contains($line, $needle)) {
                    $markers[] = [$file, $index + 1, [$rule]];
                }
            }
        }

        return $markers;
    }
}
