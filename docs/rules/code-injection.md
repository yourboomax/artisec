# Code injection with eval and friends

<!-- meta:start -->

| Rule id          | Severity | Confidence | CWE                                                                                                                                             | OWASP Top 10:2025                                                      |
| ---------------- | -------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `code-injection` | Critical | High       | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') | [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/) |

eval(), create_function() or a dynamic call with a user chosen function name turns data into PHP code, which ends in remote code execution when the data comes from a user.

**Fix in one line:** Remove eval(). Map the input to a fixed set of closures or class names (an allow list) and call those.

<!-- meta:end -->

## What it finds

- `eval()` with request input (critical) or with any value that is not a literal (high, medium confidence)
- `create_function()`, which compiles a string like `eval()` and no longer exists in PHP 8
- `call_user_func()`, `call_user_func_array()` and `$callback()` where the request chooses the function name

## Why it matters

Whatever reaches `eval()` runs as PHP with full access to the app, the database and the environment. A "calculator" that evaluates `$request->formula` accepts `system('id')` just as well as `1+1`. Letting the request pick a function name is the same problem one step removed: `?callback=system&arg=id`.

## Vulnerable code

```php
public function calculate(Request $request)
{
    return eval('return '.$request->input('formula').';');
}

public function export(Request $request)
{
    return call_user_func($request->input('format').'Export', $this->rows());
}
```

## Fixed code

```php
use Symfony\Component\ExpressionLanguage\ExpressionLanguage;

public function calculate(CalculateRequest $request)
{
    // A real expression parser, not PHP
    return (new ExpressionLanguage)->evaluate($request->validated('formula'));
}

public function export(Request $request)
{
    $exporters = ['csv' => $this->csvExport(...), 'xlsx' => $this->xlsxExport(...)];

    abort_unless(isset($exporters[$request->input('format')]), 400);

    return $exporters[$request->input('format')]($this->rows());
}
```

## How the scanner decides

Taint tracking for `eval()` with input and for dynamic calls. A non literal `eval()` is reported with medium confidence even without traced input, because there is almost never a good reason for it in a Laravel app.

## Ignoring a finding

```php
// security-ignore code-injection -- the template is compiled from a file in resources/, not from input
eval($compiled);
```

## References

- [PHP manual: eval](https://www.php.net/manual/en/function.eval.php)
- [OWASP: Code Injection](https://owasp.org/www-community/attacks/Code_Injection)
