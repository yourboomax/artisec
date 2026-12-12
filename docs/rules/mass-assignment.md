# Mass assignment

<!-- meta:start -->

| Rule id           | Severity | Confidence | CWE                                                                                                                                       | OWASP Top 10:2025                                                                                                          |
| ----------------- | -------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `mass-assignment` | High     | Medium     | [CWE-915](https://cwe.mitre.org/data/definitions/915.html) Improperly Controlled Modification of Dynamically-Determined Object Attributes | [A08:2025 Software or Data Integrity Failures](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/) |

Every request field is written to a model or table at once ($request->all() into create(), update() or fill()), or model protection is switched off with $guarded = [] or Model::unguard(), so a user can set columns the form never showed, such as is_admin.

**Fix in one line:** Write $request->validated() or $request->only([...]) instead of $request->all(), and list writable columns in $fillable rather than emptying $guarded.

<!-- meta:end -->

## What it finds

- `create()`, `update()`, `fill()`, `firstOrCreate()`, `updateOrCreate()`, `insert()`, `upsert()` and `new Model()` with every request field at once: `$request->all()`, `$request->input()` without a key, `$request->except([...])`, `$_POST` and arrays merged from them
- `forceFill()` and `forceCreate()` with the same input (critical, they ignore `$fillable` and `$guarded`)
- `Model::unguard()` outside seeders and migrations
- `protected $guarded = []` on a model (low severity, low confidence)

## Why it matters

A form shows `name` and `email`, but nothing stops the browser from also sending `is_admin=1` or `team_id=7`. With `$request->all()` and a model that accepts those columns, the user just promoted themselves or moved into another tenant. GitHub lost control of a repository this way in 2012, through a Rails app with the same pattern.

## Vulnerable code

```php
class User extends Authenticatable
{
    protected $guarded = [];
}

public function update(Request $request, User $user)
{
    $user->update($request->all());
}
```

## Fixed code

```php
class User extends Authenticatable
{
    protected $fillable = ['name', 'email'];
}

public function update(UpdateUserRequest $request, User $user)
{
    $user->update($request->validated());
}
```

`validated()` only contains fields that have a validation rule, and `$fillable` stops anything else at the model.

## How the scanner decides

The scanner reads the model's class file when it can tell which model is written:

| Situation                                                                                                 | Result                                                |
| --------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| Model has `$guarded = []`                                                                                 | high severity, high confidence                        |
| `$fillable` lists a privilege column (`is_admin`, `role`, `team_id`, `company_id`, `balance` and similar) | high severity, high confidence, the columns are named |
| `$fillable` lists only ordinary columns                                                                   | not reported, that is the protection Laravel intends  |
| Model unknown, static call such as `Order::create()`                                                      | medium confidence                                     |
| Model unknown, instance call such as `$this->repo->update()`                                              | low confidence                                        |

The model is known for typed parameters (route model binding), `new Model`, and `Model::find()` and its relatives. A privilege column the code sets itself after the write, such as `$item->company_id = auth()->user()->company_id`, is not counted.

## Ignoring a finding

```php
// security-ignore mass-assignment -- Setting has a fixed key list, see Setting::$fillable
$setting->update($request->all());
```

## References

- [Laravel docs: mass assignment](https://laravel.com/docs/eloquent#mass-assignment)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [OWASP API Security Top 10: API3 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
