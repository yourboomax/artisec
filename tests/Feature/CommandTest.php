<?php

use Symfony\Component\Console\Tester\ApplicationTester;
use Symfony\Component\Process\Process;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Console\Application;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;
use Yourboomax\SecurityScanner\Scanner;
use Yourboomax\SecurityScanner\Tests\Support\FakeComposerAudit;

beforeEach(function (): void {
    $this->root = sys_get_temp_dir().'/lss-cli-'.bin2hex(random_bytes(4));
    mkdir($this->root.'/app/Http/Controllers', 0777, true);
    file_put_contents($this->root.'/app/Http/Controllers/ReportController.php', <<<'PHP'
        <?php
        namespace App\Http\Controllers;
        use Illuminate\Http\Request;
        use Illuminate\Support\Facades\DB;
        class ReportController extends Controller
        {
            public function index(Request $request)
            {
                return DB::select('SELECT * FROM reports ORDER BY '.$request->input('sort'));
            }

            public function show()
            {
                return env('REPORTS_DISK');
            }
        }
        PHP);

    $application = new Application(new Scanner(RuleRegistry::all(new FakeComposerAudit)));
    $application->setAutoExit(false);
    $this->tester = new ApplicationTester($application);
});

afterEach(function (): void {
    (new Process(['rm', '-rf', $this->root]))->run();
});

it('prints findings and fails on high severity by default', function (): void {
    $exit = $this->tester->run(['command' => 'scan', 'path' => $this->root]);
    $display = $this->tester->getDisplay();

    expect($exit)->toBe(1)
        ->and($display)->toContain('app/Http/Controllers/ReportController.php', 'CRITICAL', 'sql-injection', 'Fix:', 'CWE-89', '2 issues');
});

it('exits 0 when nothing reaches --fail-on', function (): void {
    expect($this->tester->run(['command' => 'scan', 'path' => $this->root, '--rule' => ['env-outside-config']]))->toBe(0)
        ->and($this->tester->run(['command' => 'scan', 'path' => $this->root, '--fail-on' => 'none']))->toBe(0)
        ->and($this->tester->run(['command' => 'scan', 'path' => $this->root, '--rule' => ['env-outside-config'], '--fail-on' => 'low']))->toBe(1);
});

it('writes JSON with a summary and every finding field', function (): void {
    $this->tester->run(['command' => 'scan', 'path' => $this->root, '--format' => 'json']);
    $json = json_decode($this->tester->getDisplay(), true);

    expect($json['tool'])->toBe(Brand::NAME)
        ->and($json['summary']['findings'])->toBe(2)
        ->and($json['summary']['by_severity']['critical'])->toBe(1)
        ->and($json['findings'][0])->toHaveKeys(['rule', 'severity', 'confidence', 'file', 'line', 'message', 'fix', 'cwe', 'owasp', 'docs', 'fingerprint'])
        ->and($json['findings'][0]['cwe'])->toBe('CWE-89')
        ->and($json['findings'][0]['owasp'])->toBe('A05:2025');
});

it('writes SARIF that GitHub code scanning accepts', function (): void {
    $file = $this->root.'/report.sarif';
    $this->tester->run(['command' => 'scan', 'path' => $this->root, '--format' => 'sarif', '--output' => $file], ['capture_stderr_separately' => true]);
    $sarif = json_decode((string) file_get_contents($file), true);
    $run = $sarif['runs'][0];
    $result = $run['results'][0];
    $rule = $run['tool']['driver']['rules'][$result['ruleIndex']];

    expect($sarif['version'])->toBe('2.1.0')
        ->and($run['tool']['driver']['rules'])->toHaveCount(count(RuleRegistry::all()))
        ->and($rule['id'])->toBe($result['ruleId'])
        ->and($rule['properties']['security-severity'])->toBe('9.5')
        ->and($rule['properties']['tags'])->toContain('security', 'external/cwe/cwe-89')
        ->and($result['locations'][0]['physicalLocation']['artifactLocation']['uri'])->toBe('app/Http/Controllers/ReportController.php')
        ->and($result['locations'][0]['physicalLocation']['region']['startLine'])->toBe(9)
        ->and($result['partialFingerprints'])->toHaveKey(Brand::NAME.'/v1')
        ->and($this->tester->getErrorOutput())->toContain('2 issues');
});

it('writes a Markdown report', function (): void {
    $this->tester->run(['command' => 'scan', 'path' => $this->root, '--format' => 'markdown']);

    expect($this->tester->getDisplay())->toContain('# '.Brand::DISPLAY_NAME.' report', '| Critical | 1 |', '`app/Http/Controllers/ReportController.php:9`', '**Fix:**');
});

it('generates a baseline and then only reports new findings', function (): void {
    expect($this->tester->run(['command' => 'scan', 'path' => $this->root, '--generate-baseline' => null]))->toBe(0)
        ->and(is_file($this->root.'/'.Brand::BASELINE_FILE))->toBeTrue()
        ->and($this->tester->run(['command' => 'scan', 'path' => $this->root]))->toBe(0)
        ->and($this->tester->getDisplay())->toContain('No issues found', '2 in baseline');

    file_put_contents($this->root.'/app/Http/Controllers/NewController.php', "<?php\nnamespace App\\Http\\Controllers;\nclass NewController extends Controller { public function a(\\Illuminate\\Http\\Request \$r) { echo \$r->input('q'); } }\n");

    expect($this->tester->run(['command' => 'scan', 'path' => $this->root]))->toBe(1)
        ->and($this->tester->getDisplay())->toContain('xss-response');
});

it('reads the config file from the project root', function (): void {
    file_put_contents($this->root.'/'.Brand::CONFIG_FILE, json_encode(['rules' => ['sql-injection' => false], 'fail_on' => 'low']));

    expect($this->tester->run(['command' => 'scan', 'path' => $this->root]))->toBe(1)
        ->and($this->tester->getDisplay())->not->toContain('sql-injection')
        ->and($this->tester->getDisplay())->toContain('env-outside-config');
});

it('exits 2 on bad input', function (array $input): void {
    expect($this->tester->run(['command' => 'scan', 'path' => $this->root, ...$input], ['capture_stderr_separately' => true]))->toBe(2);
})->with([
    'unknown format' => [['--format' => 'xml']],
    'unknown rule' => [['--rule' => ['no-such-rule']]],
    'bad severity' => [['--fail-on' => 'severe']],
    'missing baseline' => [['--baseline' => '/nonexistent/baseline.json']],
]);

it('exits 2 when the path is not a directory', function (): void {
    expect($this->tester->run(['command' => 'scan', 'path' => '/nonexistent/app'], ['capture_stderr_separately' => true]))->toBe(2);
});

it('lists the rules as a Markdown table', function (): void {
    $this->tester->run(['command' => 'rules', '--format' => 'markdown']);

    expect(substr_count($this->tester->getDisplay(), '| [`'))->toBe(count(RuleRegistry::all()));
});

it('runs from the bin script', function (): void {
    $process = new Process([PHP_BINARY, dirname(__DIR__, 2).'/bin/'.Brand::NAME, 'scan', $this->root, '--no-audit', '--format', 'json']);
    $process->run();

    expect($process->getExitCode())->toBe(1)
        ->and(json_decode($process->getOutput(), true)['summary']['findings'])->toBe(2);
});

it('keeps code with backticks inside its Markdown fence', function (): void {
    file_put_contents($this->root.'/app/Http/Controllers/ShellController.php', <<<'PHP'
        <?php
        namespace App\Http\Controllers;
        class ShellController extends Controller { public function a(\Illuminate\Http\Request $r) { return shell_exec('echo "```" '.$r->input('d')); } }
        PHP);

    $this->tester->run(['command' => 'scan', 'path' => $this->root, '--format' => 'markdown', '--rule' => ['command-injection']]);

    expect($this->tester->getDisplay())->toContain("````php\n", "\n````\n");
});
