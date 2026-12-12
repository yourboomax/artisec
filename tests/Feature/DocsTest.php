<?php

use Symfony\Component\Process\Process;
use Yourboomax\SecurityScanner\Rules\Rule;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;

dataset('rule ids', fn (): array => array_map(fn (Rule $rule): string => $rule->meta()->id, RuleRegistry::all()));

it('has a docs page with every section for the rule', function (string $id): void {
    $path = dirname(__DIR__, 2).'/docs/rules/'.$id.'.md';

    expect($path)->toBeFile();

    $page = (string) file_get_contents($path);

    expect($page)->toContain(
        '## What it finds',
        '## Why it matters',
        '## Vulnerable code',
        '## Fixed code',
        '## How the scanner decides',
        '## Ignoring a finding',
        '## References',
        '`'.$id.'`',
    );
})->with('rule ids');

it('keeps the generated docs tables in sync with the rule metadata', function (): void {
    $process = new Process([PHP_BINARY, dirname(__DIR__, 2).'/tools/generate-docs.php', '--check']);
    $process->run();

    expect($process->getExitCode())->toBe(0, $process->getErrorOutput());
});

it('describes every rule in plain sentences', function (string $id): void {
    $rule = array_values(array_filter(RuleRegistry::all(), fn (Rule $rule): bool => $rule->meta()->id === $id))[0];
    $meta = $rule->meta();

    expect($id)->toMatch('/^[a-z0-9]+(-[a-z0-9]+)*$/')
        ->and($meta->cwe)->toBeGreaterThan(0)
        ->and($meta->summary)->toEndWith('.')
        ->and($meta->summary.$meta->fix.$meta->title)->not->toContain('—', ';');
})->with('rule ids');
