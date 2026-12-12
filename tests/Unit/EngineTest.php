<?php

use Yourboomax\SecurityScanner\Baseline;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Config\Config;
use Yourboomax\SecurityScanner\Config\ConfigException;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\InlineIgnore;
use Yourboomax\SecurityScanner\Project\EnvFile;
use Yourboomax\SecurityScanner\Rules\SqlInjectionRule;
use Yourboomax\SecurityScanner\Severity;

function sqlFinding(string $file = 'app/A.php', int $line = 10, string $snippet = 'DB::select($sql);'): Finding
{
    return new Finding((new SqlInjectionRule)->meta(), $file, $line, 'message', Severity::Critical, Confidence::High, 'fix', $snippet);
}

it('reads ignore comments on the line or the line above', function (string $line, string $above, bool $ignored): void {
    $ignore = new InlineIgnore(['sql-injection', 'xss-response']);

    expect($ignore->suppresses(sqlFinding(), $line, $above))->toBe($ignored);
})->with([
    'same line with rule' => ['DB::select($sql); // security-ignore sql-injection', '', true],
    'line above' => ['DB::select($sql);', '// security-ignore sql-injection -- sorted by an allow list', true],
    'other rule only' => ['DB::select($sql); // security-ignore xss-response', '', false],
    'no rule id means every rule' => ['DB::select($sql);', '# security-ignore', true],
    'blade comment' => ['{!! $x !!} {{-- security-ignore sql-injection --}}', '', true],
    'several rules' => ['x(); // security-ignore xss-response, sql-injection', '', true],
    'tag inside a longer word' => ['x(); // security-ignored-later', '', false],
    'nothing' => ['DB::select($sql);', '$x = 1;', false],
]);

it('absorbs baselined findings by fingerprint, even when lines move', function (): void {
    $path = tempnam(sys_get_temp_dir(), 'baseline');
    Baseline::write($path, [sqlFinding(line: 10), sqlFinding(line: 20)]);

    [$kept, $absorbed] = Baseline::load($path)->filter([
        sqlFinding(line: 14),
        sqlFinding(line: 30),
        sqlFinding(line: 40),
        sqlFinding(line: 50, snippet: 'DB::select($other);'),
    ]);

    expect($absorbed)->toBe(2)
        ->and(array_map(fn (Finding $finding): int => $finding->line, $kept))->toBe([40, 50]);

    unlink($path);
});

it('rejects files that are not a baseline', function (): void {
    $path = tempnam(sys_get_temp_dir(), 'baseline');
    file_put_contents($path, '{"something": true}');

    expect(fn () => Baseline::load($path))->toThrow(RuntimeException::class);

    unlink($path);
});

it('reads rule switches, severity overrides and thresholds from config', function (): void {
    $config = Config::fromArray([
        'rules' => ['env-outside-config' => false, 'mass-assignment' => ['severity' => 'critical']],
        'fail_on' => 'medium',
        'min_confidence' => 'medium',
        'exclude' => ['legacy'],
    ]);

    expect($config->isRuleEnabled('env-outside-config'))->toBeFalse()
        ->and($config->isRuleEnabled('sql-injection'))->toBeTrue()
        ->and($config->severityOverrides['mass-assignment'])->toBe(Severity::Critical)
        ->and($config->failOn)->toBe(Severity::Medium)
        ->and($config->minConfidence)->toBe(Confidence::Medium)
        ->and($config->exclude)->toBe(['legacy']);
});

it('lets the command line narrow the config', function (): void {
    $config = (new Config)->withOverrides(onlyRules: ['sql-injection'], failOn: 'none');

    expect($config->isRuleEnabled('sql-injection'))->toBeTrue()
        ->and($config->isRuleEnabled('ssrf'))->toBeFalse()
        ->and($config->failOn)->toBeNull();
});

it('rejects unknown config keys and values', function (array $data): void {
    expect(fn () => Config::fromArray($data))->toThrow(ConfigException::class);
})->with([
    'unknown key' => [['fail_level' => 'high']],
    'bad severity' => [['fail_on' => 'severe']],
    'bad rule setting' => [['rules' => ['ssrf' => 'off']]],
]);

it('parses env files like dotenv does, without loading them', function (): void {
    $env = EnvFile::parse('.env.production', <<<'ENV'
        # comment
        APP_DEBUG=true # trailing comment
        export APP_ENV="production"
        APP_KEY='base64:abc#def'
        EMPTY=
        ENV);

    expect($env->isTrue('APP_DEBUG'))->toBeTrue()
        ->and($env->get('APP_ENV'))->toBe('production')
        ->and($env->get('APP_KEY'))->toBe('base64:abc#def')
        ->and($env->get('EMPTY'))->toBe('')
        ->and($env->line('APP_ENV'))->toBe(3)
        ->and($env->isProduction())->toBeTrue()
        ->and(EnvFile::parse('.env.example', '')->isTemplate())->toBeTrue()
        ->and(EnvFile::parse('.env', 'APP_ENV=production')->isProduction())->toBeTrue()
        ->and(EnvFile::parse('.env.testing', 'APP_ENV=production')->isProduction())->toBeFalse();
});
