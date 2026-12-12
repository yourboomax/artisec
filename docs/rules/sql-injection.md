# SQL injection in raw queries

<!-- meta:start -->

| Rule id         | Severity | Confidence | CWE                                                                                                                                           | OWASP Top 10:2025                                                      |
| --------------- | -------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `sql-injection` | Critical | High       | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') | [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/) |

User input is built into SQL passed to DB::raw(), whereRaw(), DB::select() or a similar raw method, so an attacker can change the query.

**Fix in one line:** Keep the SQL constant and pass values as bindings: whereRaw("price > ?", [$price]). For column names and sort directions, map input to an allow list first.

<!-- meta:end -->

## What it finds

Eloquent and the query builder bind values for you. The raw escape hatches do not: `DB::raw()`, `whereRaw()`, `orWhereRaw()`, `havingRaw()`, `orderByRaw()`, `groupByRaw()`, `selectRaw()`, `fromRaw()`, `DB::select()`, `DB::statement()`, `DB::unprepared()` and the other `DB::` methods that take a SQL string. The rule reports a call when request input ends up inside that SQL string, through concatenation, string interpolation or `sprintf()`.

## Why it matters

The database cannot tell the developer's SQL from the attacker's text. A search term such as `' OR 1=1 --` returns every row, and a sort parameter such as `(SELECT password FROM users LIMIT 1)` leaks data one character at a time. Sort and group parameters are the classic case in Laravel, because `orderBy()` with a column from the request looks harmless and `orderByRaw()` is one autocomplete away.

## Vulnerable code

```php
public function index(Request $request)
{
    $term = $request->input('q');
    $sort = $request->query('sort', 'name');

    return Product::whereRaw("name LIKE '%$term%'")
        ->orderByRaw($sort)
        ->get();
}
```

## Fixed code

```php
private const SORTABLE = ['name', 'price', 'created_at'];

public function index(Request $request)
{
    $sort = in_array($request->query('sort'), self::SORTABLE, true) ? $request->query('sort') : 'name';

    return Product::whereRaw('name LIKE ?', ['%'.$request->input('q').'%'])
        ->orderBy($sort)
        ->get();
}
```

Values go in the bindings array. Identifiers such as column names cannot be bound, so they come from an allow list.

## How the scanner decides

- **High confidence:** request input is traced into the SQL argument within the same method (see [taint tracking](../how-it-works.md)).
- **Medium confidence:** the value is a URL parameter of a controller action or a public Livewire property.
- **Low confidence:** the SQL is built from a variable the scanner cannot trace, for example a method parameter in a repository. These are hidden by default and shown with `--min-confidence=low`.

Values cast with `(int)`, `intval()` or `$request->integer()`, values picked by a `match` of literals, values checked with `in_array()` and fields validated as `integer`, `uuid`, `in:...` and similar are treated as safe.

## Ignoring a finding

```php
// security-ignore sql-injection -- $column comes from the SORTABLE allow list above
$query->orderByRaw($column.' DESC');
```

## References

- [Laravel docs: raw expressions](https://laravel.com/docs/queries#raw-expressions)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [PortSwigger Web Security Academy: SQL injection](https://portswigger.net/web-security/sql-injection)
