<?php

use Yourboomax\SecurityScanner\Rules\CommandInjectionRule;
use Yourboomax\SecurityScanner\Rules\CsrfExceptionWildcardRule;
use Yourboomax\SecurityScanner\Rules\HardcodedSecretRule;
use Yourboomax\SecurityScanner\Rules\InsecureRandomnessRule;
use Yourboomax\SecurityScanner\Rules\OpenRedirectRule;
use Yourboomax\SecurityScanner\Rules\SqlInjectionRule;
use Yourboomax\SecurityScanner\Rules\SsrfRule;
use Yourboomax\SecurityScanner\Rules\Support\SecretValue;
use Yourboomax\SecurityScanner\Rules\UploadMissingValidationRule;
use Yourboomax\SecurityScanner\Rules\WeakPasswordHashingRule;

it('treats a URL as attacker controlled unless the literal reaches the slash after the host', function (string $url, int $expected): void {
    expect(scanPhp(new SsrfRule, controller("\$u = \$request->input('u');\nHttp::get({$url});")))->toHaveCount($expected);
})->with([
    'whole URL from input' => ['$u', 1],
    'host fixed, path from input' => ['"https://api.example.test/users/".$u', 0],
    'host not closed by a slash' => ['"https://api.example.test".$u', 1],
    'interpolated path' => ['"https://api.example.test/v1/{$u}"', 0],
    'config base URL' => ["config('services.api.url').'/users/'.\$u", 0],
]);

it('keeps redirects to local paths quiet', function (string $target, int $expected): void {
    expect(scanPhp(new OpenRedirectRule, controller("\$n = \$request->input('next');\nreturn redirect()->to({$target});")))->toHaveCount($expected);
})->with([
    'full URL from input' => ['$n', 1],
    'local path' => ["'/account?tab='.\$n", 0],
    'protocol relative' => ["'//'.\$n", 1],
]);

it('does not count escapeshellarg wrapped values or argument arrays as injection', function (string $call, int $expected): void {
    expect(scanPhp(new CommandInjectionRule, controller("\$f = \$request->input('f');\n{$call};")))->toHaveCount($expected);
})->with([
    'escaped' => ['exec("gzip ".escapeshellarg($f))', 0],
    'array form' => ['\\Illuminate\Support\Facades\Process::run(["gzip", $f])', 0],
    'string form' => ['\\Illuminate\Support\Facades\Process::run("gzip $f")', 1],
    'backticks' => ['`gzip $f`', 1],
    'symfony shell line' => ['Symfony\Component\Process\Process::fromShellCommandline("gzip ".$f)', 1],
]);

it('reports SQL built from unknown variables with low confidence only', function (): void {
    $findings = scanPhp(new SqlInjectionRule, <<<'PHP'
        <?php
        namespace App\Repositories;
        use Illuminate\Support\Facades\DB;
        class UserRepository
        {
            public function search(string $column, int $limit)
            {
                return DB::select("SELECT * FROM users ORDER BY {$column} LIMIT {$limit}");
            }
        }
        PHP, 'app/Repositories/UserRepository.php');

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->confidence->value)->toBe('low')
        ->and($findings[0]->message)->toContain('$column');
});

it('only treats a builder method as raw SQL when it takes SQL', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        DB::table('users')->where('name', $request->name)->update(['name' => $request->name]);
        DB::table('users')->select($request->columns)->get();
        DB::connection('report')->select('SELECT * FROM t WHERE a = '.$request->a);
        PHP));

    expect(lines($findings))->toBe([16]);
});

it('finds known token formats anywhere and generic secrets by name', function (): void {
    // Built at runtime so no scanner or push protection sees a real looking
    // token in this repository.
    $stripe = 'sk_'.'live_'.str_repeat('4eC39HqLyjWDarjtT1zdp7dc', 1);
    $github = 'ghp_'.str_repeat('A1b2C3d4E5', 4);

    $code = <<<PHP
        <?php
        return [
            'stripe' => '{$stripe}',
            'github' => ['token' => '{$github}'],
            'mail' => ['password' => 'Tr0ub4dor&3xyz'],
            'labels' => ['password' => 'Your password', 'token_field' => 'api_token_value1'],
            'placeholders' => ['secret' => 'your-secret-here', 'api_key' => 'changeme'],
            'rules' => ['password' => 'required|min:8'],
        ];
        PHP;

    expect(lines(scanPhp(new HardcodedSecretRule, $code, 'config/services.php')))->toBe([3, 4, 5]);
});

it('tells real looking values from placeholders', function (string $value, bool $real): void {
    expect(SecretValue::looksReal($value))->toBe($real);
})->with([
    ['9f8e7d6c5b4a3f2e1d0c', true],
    ['Tr0ub4dor&3', true],
    ['your-api-key', false],
    ['changeme', false],
    ['STRIPE_SECRET', false],
    ['services.stripe.secret', false],
    ['required|string', false],
    ['secret', false],
    ['https://example.test', false],
]);

it('flags weak random sources only when the value guards something', function (): void {
    $code = controller(<<<'PHP'
        $token = Str::random(32) . mt_rand();
        $otp = rand(1000, 9999);
        $retryDelay = rand(10, 100);
        $countryCode = rand(1, 99);
        $pin = mt_rand(1000, 9999);
        $color = '#'.dechex(mt_rand(0, 0xFFFFFF));
        PHP);

    expect(lines(scanPhp(new InsecureRandomnessRule, $code)))->toBe([14, 15, 18]);
});

it('flags fast hashes of passwords but not of other data', function (): void {
    $code = controller(<<<'PHP'
        $a = md5($request->password);
        $b = sha1($user->newPassword . $salt);
        $c = hash('sha256', $data['pwd']);
        $d = md5($request->input('email'));
        $e = hash('sha256', $resetToken);
        PHP);

    expect(lines(scanPhp(new WeakPasswordHashingRule, $code)))->toBe([14, 15, 16]);
});

it('reads file rules written as strings, arrays and File objects', function (): void {
    $code = <<<'PHP'
        <?php
        namespace App\Http\Requests;
        use Illuminate\Foundation\Http\FormRequest;
        use Illuminate\Validation\Rules\File;
        class UploadRequest extends FormRequest
        {
            public function rules(): array
            {
                return [
                    'a' => 'file',
                    'b' => ['required', 'file', 'max:100'],
                    'c' => 'image',
                    'd' => [File::types(['pdf'])->max(1024)],
                    'e' => [File::image()],
                    'f' => 'required|file|mimes:pdf|max:10',
                ];
            }
        }
        PHP;

    expect(lines(scanPhp(new UploadMissingValidationRule, $code, 'app/Http/Requests/UploadRequest.php')))->toBe([10, 11, 12, 14]);
});

it('sees CSRF exceptions in every Laravel version style', function (): void {
    $code = <<<'PHP'
        <?php
        use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
        $middleware->validateCsrfTokens(except: ['*']);
        VerifyCsrfToken::except(['hooks/*']);
        $middleware->validateCsrfTokens(except: ['stripe/webhook']);
        PHP;

    $findings = scanPhp(new CsrfExceptionWildcardRule, $code, 'bootstrap/app.php');

    expect(lines($findings))->toBe([3, 4])
        ->and($findings[0]->severity->value)->toBe('high')
        ->and($findings[1]->confidence->value)->toBe('low');
});
