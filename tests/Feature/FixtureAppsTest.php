<?php

use Yourboomax\SecurityScanner\Rules\Rule;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;
use Yourboomax\SecurityScanner\Tests\Support\Fixtures;

dataset('rules', fn (): array => array_map(fn (Rule $rule): string => $rule->meta()->id, RuleRegistry::all()));

it('detects every marked line for the rule in the vulnerable app', function (string $rule): void {
    $expected = Fixtures::expected('vulnerable-app', $rule);

    expect($expected)->not->toBeEmpty("The vulnerable app has no 'expect: {$rule}' marker yet.")
        ->and(Fixtures::found('vulnerable-app', $rule))->toBe($expected);
})->with('rules');

it('reports nothing for the rule in the safe app', function (string $rule): void {
    expect(Fixtures::found('safe-app', $rule))->toBe([]);
})->with('rules');

it('reports nothing in the vulnerable app that is not marked', function (): void {
    expect(Fixtures::found('vulnerable-app'))->toBe(Fixtures::expected('vulnerable-app'));
});

it('scans the fixtures without parse errors or crashing rules', function (string $fixture): void {
    expect(Fixtures::scan($fixture)->errors)->toBe([]);
})->with(['vulnerable-app', 'safe-app']);
