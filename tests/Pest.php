<?php

use PhpParser\Node;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Php\RuleRunner;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Rules\PhpRule;

/**
 * Runs one PHP rule over a snippet. The path decides what the code is, for
 * example a controller under app/Http/Controllers or a routes file.
 *
 * @return list<Finding>
 */
function scanPhp(PhpRule $rule, string $code, string $path = 'app/Http/Controllers/ExampleController.php'): array
{
    $findings = new FindingCollector;
    $errors = RuleRunner::run(SourceFile::fromString($path, $code), [$rule], $findings);

    expect($errors)->toBe([]);

    return $findings->all();
}

/**
 * Wraps a method body in a controller action that receives the request.
 */
function controller(string $body, string $signature = 'Request $request'): string
{
    return <<<PHP
        <?php

        namespace App\\Http\\Controllers;

        use Illuminate\\Http\\Request;
        use Illuminate\\Support\\Facades\\DB;
        use Illuminate\\Support\\Facades\\Http;
        use Illuminate\\Support\\Facades\\Storage;

        class ExampleController extends Controller
        {
            public function handle({$signature})
            {
                {$body}
            }
        }
        PHP;
}

/**
 * @param  list<Finding>  $findings
 * @return list<int>
 */
function lines(array $findings): array
{
    return array_map(fn (Finding $finding): int => $finding->line, $findings);
}

expect()->extend('toBeNode', fn () => $this->toBeInstanceOf(Node::class));
