<?php

use Yourboomax\SecurityScanner\Rules\MassAssignmentRule;
use Yourboomax\SecurityScanner\Rules\SqlInjectionRule;
use Yourboomax\SecurityScanner\Rules\XssResponseRule;

it('follows input through assignments, concatenation and string helpers', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        $name = trim($request->input('name'));
        $where = "name = '" . strtolower($name) . "'";
        DB::select('SELECT * FROM users WHERE ' . $where);
        PHP));

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->message)->toContain("\$request->input('name')");
});

it('forgets taint when a variable is reassigned with a safe value', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        $sort = $request->input('sort');
        $sort = 'created_at';
        DB::select("SELECT * FROM users ORDER BY {$sort}");
        PHP));

    expect($findings)->toBe([]);
});

it('treats casts, intval and allow list matches as safe', function (string $line): void {
    expect(scanPhp(new SqlInjectionRule, controller($line."\nDB::select('SELECT * FROM t WHERE id = '.\$id);")))->toBe([]);
})->with([
    'int cast' => '$id = (int) $request->input("id");',
    'intval' => '$id = intval($request->id);',
    'integer()' => '$id = $request->integer("id");',
    'match' => '$id = match ($request->input("id")) { "a" => 1, default => 2 };',
]);

it('knows request() helper, the Request facade and superglobals as sources', function (string $source): void {
    $findings = scanPhp(new SqlInjectionRule, controller("DB::statement('DROP TABLE '.{$source});", ''));

    expect($findings)->toHaveCount(1);
})->with([
    'request helper' => "request('table')",
    'request object' => "request()->input('table')",
    'facade' => "\\Illuminate\\Support\\Facades\\Request::input('table')",
    'get' => "\$_GET['table']",
    'cookie' => "\$_COOKIE['table']",
]);

it('marks untyped and string controller arguments as medium confidence route input', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller('DB::select("SELECT * FROM {$table}");', 'string $table'));

    expect($findings)->toHaveCount(1)
        ->and($findings[0]->confidence->value)->toBe('medium');
});

it('ignores int typed controller arguments', function (): void {
    expect(scanPhp(new SqlInjectionRule, controller('DB::select("SELECT * FROM t WHERE id = {$id}");', 'int $id')))->toBe([]);
});

it('carries taint into closures through use and into arrow functions', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        $term = $request->input('q');
        $first = function () use ($term) { return DB::select("SELECT * FROM t WHERE a = '$term'"); };
        $second = fn () => DB::select("SELECT * FROM t WHERE b = '$term'");
        $third = function () { return DB::select("SELECT * FROM t WHERE c = '$term'"); };
        PHP));
    $traced = array_filter($findings, fn ($finding) => $finding->confidence->value === 'high');

    expect($traced)->toHaveCount(2);
});

it('treats $this inside a FormRequest as the request', function (): void {
    $code = <<<'PHP'
        <?php
        namespace App\Http\Requests;
        use Illuminate\Foundation\Http\FormRequest;
        use Illuminate\Support\Facades\DB;
        class SearchRequest extends FormRequest
        {
            public function results()
            {
                return DB::select('SELECT * FROM t ORDER BY '.$this->input('sort'));
            }
        }
        PHP;

    expect(scanPhp(new SqlInjectionRule, $code, 'app/Http/Requests/SearchRequest.php'))->toHaveCount(1);
});

it('treats public Livewire properties as input unless they are locked', function (): void {
    $code = <<<'PHP'
        <?php
        namespace App\Livewire;
        use Illuminate\Support\Facades\DB;
        use Livewire\Attributes\Locked;
        use Livewire\Component;
        class Search extends Component
        {
            public $query = '';
            #[Locked]
            public $column = 'name';
            public function render()
            {
                DB::select("SELECT * FROM t WHERE {$this->column} = '{$this->query}'");
                DB::select("SELECT * FROM t ORDER BY {$this->column}");
            }
        }
        PHP;

    expect(lines(scanPhp(new SqlInjectionRule, $code, 'app/Livewire/Search.php')))->toBe([13]);
});

it('knows the whole request from a single field for mass assignment', function (): void {
    $findings = scanPhp(new MassAssignmentRule, controller(<<<'PHP'
        $everything = $request->all();
        $one = $request->only('name');
        $valid = $request->validated();
        $user->update($everything);
        $user->update($one);
        $user->update($valid);
        $user->update(array_merge($request->except('role'), ['team_id' => 1]));
        PHP));

    expect($findings)->toHaveCount(2);
});

it('does not report arrays returned from actions as XSS, they become JSON', function (): void {
    expect(scanPhp(new XssResponseRule, controller('return $request->only(["q"]);')))->toBe([])
        ->and(scanPhp(new XssResponseRule, controller('return $request->q;')))->toHaveCount(1);
});
