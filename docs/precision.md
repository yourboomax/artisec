# Precision notes

The rules were tuned by scanning six popular open source Laravel apps and reading every finding. This page records the numbers, what was changed because of them, and what is still known to be noisy. It only gives totals per app and per rule. Anything that looked worth a closer look in someone else's code goes to that project privately, never into this repository.

## The apps

Shallow clones of the default branch on 13 December 2026, scanned with `--no-audit --min-confidence=low` on PHP 8.5 (Apple M series).

| App                                                       | PHP and Blade files |   Time | High | Medium | Low |
| --------------------------------------------------------- | ------------------: | -----: | ---: | -----: | --: |
| [BookStack](https://github.com/BookStackApp/BookStack)    |               1,682 |  2.8 s |    0 |      0 |  27 |
| [Firefly III](https://github.com/firefly-iii/firefly-iii) |               1,706 |  4.6 s |    0 |      0 | 717 |
| [koel](https://github.com/koel/koel)                      |               1,307 |  1.2 s |    2 |      2 |  11 |
| [laravel.io](https://github.com/laravelio/laravel.io)     |                 387 |  0.2 s |    0 |      0 |  12 |
| [Pixelfed](https://github.com/pixelfed/pixelfed)          |               2,425 |  4.2 s |    5 |      6 | 112 |
| [Snipe-IT](https://github.com/grokability/snipe-it)       |               8,657 | 12.8 s |    2 |      1 | 194 |

High and medium findings are what a default run shows: 18 across the six apps. Peak memory stayed under 150 MB on the largest app, since syntax trees are freed after each file.

## Default run: 18 findings

| Rule                        | Count |
| --------------------------- | ----: |
| `upload-missing-validation` |     6 |
| `ssl-verification-disabled` |     3 |
| `insecure-deserialization`  |     2 |
| `upload-original-filename`  |     2 |
| `env-outside-config`        |     2 |
| `insecure-session-cookie`   |     1 |
| `ssrf`                      |     1 |
| `mass-assignment`           |     1 |

On manual review every one of them matched its rule's definition. None was critical, and none was reachable without logging in. That is the expected result for mature, well maintained projects, and most of these are hardening suggestions rather than vulnerabilities.

## What changed because of the scans

The first run produced over 2,000 findings, most of them noise. In order of impact:

- **Env files.** Files such as `.env.example.complete`, `.env.docker`, `.env.dusk.local` and `.env.unit-tests` were treated as real environments. Files are now classified by every word in their name, so templates and development files are recognised, and only `.env`, production and staging files and backups such as `.env.bak` count as real.
- **Config outside `config/`.** Apps that keep their config in another folder, such as `app/Config`, made hundreds of `env()` calls look misplaced. Any folder named `config` and any file that only returns an array now counts as config.
- **Rule objects.** `Rule::in()` and `Rule::enum()` were taken for file rules, which made hundreds of ordinary fields look like unvalidated uploads. Only `File::...` and `Rule::file()` chains count now.
- **Secret names.** Translation keys in `resources/lang` and strings several calls below a variable named `password` were reported. Names must now hold the literal directly, and translation folders are skipped.
- **Middleware groups.** Routes in `routes/api.php` looked unprotected because the `auth` middleware sat in the `api` group. Groups from `app/Http/Kernel.php` and `bootstrap/app.php` are now expanded, and the file each route file is loaded with is followed.
- **Validation and guards.** A sort column checked with `in_array()` against an allow list was reported as SQL injection. Allow list checks, `parse_url()` and validation rules such as `integer`, `uuid` and `in:` now sanitize the variable.
- **Arrays are JSON.** Returning an array built from input was reported as XSS, but Laravel sends arrays as JSON. Arrays, including fields validated as `array` and variables the code writes keys into, are skipped.
- **Route parameters.** Every untyped parameter of a public controller method counted as URL input, including helpers. The name must now appear as `{name}` in a route file.
- **Mass assignment.** The rule now reads the model class from typed parameters and `Model::find()` style assignments, only reports `$fillable` when it lists privilege columns, and ignores privilege columns the code sets itself right after `fill()`.
- **Low confidence by default.** Heuristics are hidden unless `--min-confidence=low` is passed.

## Known noise at low confidence

These are hidden by default and meant for a manual review:

- `blade-unescaped-output`: 717 in Firefly III. Apps that render their own form builders with `{!! !!}` produce many of these. Every unescaped output is listed so a reviewer can check it, expect most to be fine.
- `sql-injection` at low confidence: internal variables such as table aliases and generated `CASE` expressions built into raw SQL.
- `mass-assignment` at low confidence: `$guarded = []` on models (71 in Pixelfed), and repository or service calls with `$request->all()` where the model is not visible.
- `route-missing-auth`: login, logout and embed endpoints that are public by design but not named like it.

## Known false positives

- **Path sensitive guards.** The analysis does not follow branches. A value checked with `in_array()` anywhere earlier in the method counts as safe, but a guard that compares the value with `==` inside a loop, or a check in another method, is not seen.
- **Validation in a FormRequest class.** Rules in a separate FormRequest are not read yet, only rules validated in the method itself.

## Reproducing

```bash
dir=$(mktemp -d)
git clone --depth 1 https://github.com/BookStackApp/BookStack.git "$dir/BookStack"
php bin/laravel-security-scanner scan "$dir/BookStack" --no-audit --min-confidence=low
rm -rf "$dir"
```
