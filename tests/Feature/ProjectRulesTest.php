<?php

use Symfony\Component\Process\Process;
use Yourboomax\SecurityScanner\Config\Config;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;
use Yourboomax\SecurityScanner\Scanner;
use Yourboomax\SecurityScanner\Tests\Support\FakeComposerAudit;

/**
 * A throwaway git repository with the given files, committed or not.
 *
 * @param  array<string, string>  $committed
 * @param  array<string, string>  $untracked
 */
function gitProject(array $committed, array $untracked = []): string
{
    $root = sys_get_temp_dir().'/lss-git-'.bin2hex(random_bytes(4));
    mkdir($root);

    foreach ([...$committed, ...$untracked] as $file => $contents) {
        if (! is_dir(dirname($root.'/'.$file))) {
            mkdir(dirname($root.'/'.$file), 0777, true);
        }
        file_put_contents($root.'/'.$file, $contents);
    }

    $run = fn (array $command) => (new Process($command, $root))->mustRun();
    $run(['git', 'init', '-q']);
    $run(['git', 'config', 'user.email', 'test@example.test']);
    $run(['git', 'config', 'user.name', 'Test']);

    if ($committed !== []) {
        $run(['git', 'add', '-f', '--', ...array_keys($committed)]);
        $run(['git', 'commit', '-q', '-m', 'fixture']);
    }

    return $root;
}

function removeDirectory(string $path): void
{
    (new Process(['rm', '-rf', $path]))->run();
}

/**
 * @return list<string> "rule file:line"
 */
function scanRoot(string $root, ?FakeComposerAudit $audit = null): array
{
    $result = (new Scanner(RuleRegistry::all($audit ?? new FakeComposerAudit)))->scan(new Project($root, new Config));

    return array_map(fn (Finding $finding): string => $finding->rule->id.' '.$finding->file.':'.$finding->line, $result->findings);
}

it('reports a committed .env with its secrets and key', function (): void {
    $root = gitProject(['.env' => "APP_ENV=local\nAPP_KEY=base64:".base64_encode(random_bytes(32))."\nAPP_DEBUG=true\nDB_PASSWORD=s3cr3t-Value\n"]);

    expect(scanRoot($root))->toContain('env-file-committed .env:1', 'app-key-weak .env:2', 'app-debug-enabled .env:3');

    removeDirectory($root);
});

it('warns when .env is not ignored yet', function (): void {
    $root = gitProject(['README.md' => 'app'], ['.env' => 'APP_KEY=base64:'.base64_encode(random_bytes(32))."\n"]);

    expect(scanRoot($root))->toContain('env-file-committed .env:1');

    file_put_contents($root.'/.gitignore', ".env\n");

    expect(scanRoot($root))->toBe([]);

    removeDirectory($root);
});

it('turns composer audit advisories into one finding per package', function (): void {
    $root = gitProject([
        'composer.lock' => json_encode(['packages' => [['name' => 'guzzlehttp/guzzle', 'version' => '7.4.0']]], JSON_PRETTY_PRINT),
    ]);

    $result = (new Scanner(RuleRegistry::all(new FakeComposerAudit)))->scan(new Project($root, new Config));

    expect($result->findings)->toHaveCount(1)
        ->and($result->findings[0]->severity->value)->toBe('high')
        ->and($result->findings[0]->message)->toContain('CVE-2022-29248', '2 known advisories');

    removeDirectory($root);
});

it('notes instead of failing when composer audit cannot run', function (): void {
    $root = gitProject(['composer.lock' => '{"packages": []}']);

    $result = (new Scanner(RuleRegistry::all(new FakeComposerAudit(available: false))))->scan(new Project($root, new Config));

    expect($result->errors)->toBe([])
        ->and($result->notices)->toHaveCount(1)
        ->and($result->notices[0])->toContain('vulnerable-dependency skipped');

    removeDirectory($root);
});

it('skips the audit when the config turns it off', function (): void {
    $root = gitProject(['composer.lock' => '{"packages": []}']);
    $audit = new FakeComposerAudit;

    (new Scanner(RuleRegistry::all($audit)))->scan(new Project($root, new Config(composerAudit: false)));

    expect($audit->calls)->toBe(0);

    removeDirectory($root);
});

it('applies inline ignores, severity overrides and minimum confidence', function (): void {
    $root = gitProject(['app/Http/Controllers/A.php' => <<<'PHP'
        <?php
        namespace App\Http\Controllers;
        use Illuminate\Http\Request;
        use Illuminate\Support\Facades\DB;
        class A extends Controller
        {
            public function a(Request $request)
            {
                // security-ignore sql-injection -- reviewed, the column comes from an allow list
                DB::select('SELECT * FROM t ORDER BY '.$request->sort);
                DB::select('SELECT * FROM t WHERE a = '.$request->a);
                DB::select("SELECT * FROM t WHERE b = {$unknown}");
                return env('APP_NAME');
            }
        }
        PHP]);

    $config = Config::fromArray(['rules' => ['sql-injection' => ['severity' => 'low']], 'min_confidence' => 'medium']);
    $result = (new Scanner(RuleRegistry::all(new FakeComposerAudit)))->scan(new Project($root, $config));

    expect(array_map(fn (Finding $finding): string => $finding->rule->id.':'.$finding->line.':'.$finding->severity->value, $result->findings))
        ->toBe(['sql-injection:11:low', 'env-outside-config:13:low'])
        ->and($result->ignoredInline)->toBe(1)
        ->and($result->belowConfidence)->toBe(1);

    removeDirectory($root);
});

it('skips excluded folders and honours the paths list', function (): void {
    $root = gitProject([
        'app/A.php' => "<?php\nenv('A');\n",
        'legacy/B.php' => "<?php\nenv('B');\n",
        'vendor/x/C.php' => "<?php\nenv('C');\n",
        'tests/D.php' => "<?php\nenv('D');\n",
    ]);

    $scan = fn (Config $config): array => array_map(
        fn (Finding $finding): string => $finding->file,
        (new Scanner(RuleRegistry::all(new FakeComposerAudit)))->scan(new Project($root, $config))->findings,
    );

    expect($scan(new Config))->toBe(['app/A.php', 'legacy/B.php'])
        ->and($scan(Config::fromArray(['exclude' => ['legacy']])))->toBe(['app/A.php', 'tests/D.php'])
        ->and($scan(Config::fromArray(['paths' => ['legacy']])))->toBe(['legacy/B.php']);

    removeDirectory($root);
});
