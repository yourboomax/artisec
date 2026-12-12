# How it works

## One parse, one walk

Every PHP file is parsed once with [nikic/php-parser](https://github.com/nikic/PHP-Parser), names are resolved (so `DB` means `Illuminate\Support\Facades\DB` when it is imported, and the global alias when it is not), and each node gets a link to its parent. Then a single traversal hands every node to every PHP rule. Adding a rule does not add another pass over the code.

Blade templates, env files, `composer.json`, `composer.lock`, git state and route tables are read by targeted readers instead of the PHP parser. The expression inside `{!! !!}` is parsed as PHP again, so a template rule understands `{!! $a ?? request('b') !!}` the same way a PHP rule would.

## Taint tracking

While the traversal walks a function body, it keeps a small table of which variables hold user input. It is deliberately simple: one function at a time, in source order, and the last assignment wins.

**Sources**

| Source                                                                                                            | Confidence |
| ----------------------------------------------------------------------------------------------------------------- | ---------- |
| Parameters typed `Request` or any `FormRequest`, and untyped parameters named `$request`                          | high       |
| `request('field')`, `request()->input(...)`, `Request::input(...)`, `old()`                                       | high       |
| `$this->input()` and friends inside a FormRequest                                                                 | high       |
| `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, user controlled `$_SERVER` keys                            | high       |
| `string` or untyped parameters of controller actions and route closures whose name appears as `{name}` in a route | medium     |
| Public properties of Livewire components, unless marked `#[Locked]`                                               | medium     |

**Propagation.** Taint flows through assignments, concatenation, string interpolation, `sprintf()`, common string and array functions, method calls on tainted values (`$request->string('q')->trim()`), `foreach` over tainted arrays, list destructuring, closures through `use` and arrow functions.

**Sanitizers.** Each sanitizer only helps against the sinks it was built for. `e()` and `htmlspecialchars()` make a value safe for HTML, `escapeshellarg()` for shell commands, `basename()` for paths, casts to int and `intval()` for everything. `escapeshellarg()` does nothing against SQL injection, so the scanner does not pretend it does.

**Validation.** Rules in `$request->validate()`, `$this->validate()` and `Validator::make()` are read. A field validated as `integer`, `numeric`, `boolean`, `uuid`, `date`, `in:...`, `enum`, `alpha_dash`, `regex:...` and similar can no longer carry a payload. A field validated as `array` is an array, which Laravel answers as JSON.

**Guards.** A tainted variable passed to `in_array()`, `array_search()`, `array_key_exists()` or `preg_match()` counts as checked against an allow list, and one passed to `parse_url()` or `str_starts_with()` counts as checked for URL and path use, for the rest of the function. The analysis is not path sensitive, so it cannot tell whether the check actually guards the sink. This trades a few missed findings for far fewer false ones.

**Fixed prefixes.** `"https://api.example.test/users/".$id` keeps its host when stored in a variable, so the variable is not reported as SSRF or open redirect later.

## What it does not do

- **No inter procedural analysis.** Input passed into a service method and used there is only reported with low confidence (an unknown variable built into SQL), or not at all.
- **No path sensitivity.** `if ($user->isAdmin()) { $sql .= $request->raw; }` is reported like any other flow.
- **No runtime knowledge.** Routes, middleware and macros registered by packages at runtime are invisible, which is why [route-missing-auth](rules/route-missing-auth.md) is a low confidence heuristic.
- **Unknown functions stop taint.** A custom helper `sanitize_for_sql($x)` is assumed to sanitize. A custom helper that does nothing is assumed to sanitize too. This is the main source of missed findings, and a deliberate choice for low noise.

## Confidence and severity

Severity is how bad the bug is if it is real. Confidence is how sure the scanner is that it is real. `--fail-on` uses severity, `--min-confidence` filters by confidence, and the default (`medium`) keeps heuristics out of a first run and out of CI.

## Fingerprints

Each finding has a fingerprint built from the rule, the file and the trimmed source line. Baselines and SARIF `partialFingerprints` use it, so a finding keeps its identity when code above it moves.
