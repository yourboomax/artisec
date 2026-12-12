<?php

use Symfony\Component\Process\Process;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Php\RuleRunner;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Rules\MassAssignmentRule;
use Yourboomax\SecurityScanner\Rules\OpenRedirectRule;
use Yourboomax\SecurityScanner\Rules\SqlInjectionRule;
use Yourboomax\SecurityScanner\Rules\SsrfRule;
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

it('trusts fields validated as numbers, enums or allow lists', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        $request->validate(['page' => 'required|integer', 'sort' => ['required', Rule::in(['name', 'date'])], 'q' => 'string|max:50']);
        DB::select('SELECT * FROM t ORDER BY '.$request->input('sort').' LIMIT '.$request->page);
        DB::select("SELECT * FROM t WHERE name = '".$request->input('q')."'");
        PHP));

    expect(lines($findings))->toBe([16]);
});

it('reads fields from the array validate() returns', function (): void {
    $findings = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        $data = $request->validate(['id' => 'uuid', 'name' => 'string']);
        DB::select("SELECT * FROM t WHERE id = '{$data['id']}'");
        DB::select("SELECT * FROM t WHERE name = '{$data['name']}'");
        PHP));

    expect(lines($findings))->toBe([16]);
});

it('treats an allow list check or parse_url as a guard for the rest of the function', function (): void {
    $sql = scanPhp(new SqlInjectionRule, controller(<<<'PHP'
        $sort = $request->input('sort');
        if (! in_array($sort, ['name', 'date'], true)) { abort(400); }
        DB::select('SELECT * FROM t ORDER BY '.$sort);
        PHP));
    $redirect = scanPhp(new OpenRedirectRule, controller(<<<'PHP'
        $next = $request->input('next');
        if (parse_url($next, PHP_URL_HOST) !== $request->getHost()) { return redirect('/'); }
        return redirect($next);
        PHP));

    expect($sql)->toBe([])->and($redirect)->toBe([]);
});

it('keeps a fixed host when the URL is stored in a variable first', function (): void {
    $findings = scanPhp(new SsrfRule, controller(<<<'PHP'
        $url = 'https://api.example.test/v1/'.$request->input('path');
        $base = config('services.api.url');
        $other = $base.'/users/'.$request->input('id');
        Http::get($url);
        Http::get($other);
        Http::get($request->input('callback'));
        PHP));

    expect(lines($findings))->toBe([19]);
});

it('treats arrays built from input as JSON responses', function (): void {
    expect(scanPhp(new XssResponseRule, controller(<<<'PHP'
        $result = ['query' => $request->input('q')];
        $result['count'] = 3;
        return $result;
        PHP)))->toBe([])
        ->and(scanPhp(new XssResponseRule, controller('return ["q" => $request->q];')))->toBe([]);
});

it('does not count attributes the code sets itself after a mass write', function (): void {
    $root = sys_get_temp_dir().'/lss-model-'.bin2hex(random_bytes(4));
    mkdir($root.'/app/Models', 0777, true);
    file_put_contents($root.'/app/Models/Item.php', "<?php\nnamespace App\\Models;\nclass Item extends \\Illuminate\\Database\\Eloquent\\Model { protected \$fillable = ['name', 'company_id']; }\n");

    $code = <<<'PHP'
        <?php
        namespace App\Http\Controllers;
        use App\Models\Item;
        use Illuminate\Http\Request;
        class ItemController extends Controller
        {
            public function update(Request $request, Item $item)
            {
                $item->fill($request->all());
                $item->company_id = auth()->user()->company_id;
                $item->save();
            }

            public function store(Request $request)
            {
                $item = new Item;
                $item->fill($request->all());
                $item->save();
            }
        }
        PHP;

    $findings = new FindingCollector;
    RuleRunner::run(
        SourceFile::fromString('app/Http/Controllers/ItemController.php', $code),
        [new MassAssignmentRule],
        $findings,
        new Project($root),
    );

    expect(lines($findings->all()))->toBe([17])
        ->and($findings->all()[0]->message)->toContain('company_id');

    (new Process(['rm', '-rf', $root]))->run();
});
