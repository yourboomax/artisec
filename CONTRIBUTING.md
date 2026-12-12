# Contributing

Thanks for helping. New rules, false positive reports, missed vulnerabilities and better docs are all welcome.

## Getting started

```bash
git clone https://github.com/yourboomax/laravel-security-scanner.git
cd laravel-security-scanner
composer install
php bin/laravel-security-scanner scan tests/Fixtures/vulnerable-app --min-confidence=low
```

## Before you push

```bash
composer run check
```

This runs the same checks as CI, in the same order, and stops at the first failure:

1. `composer lint:check` checks PHP style with Pint. Pint needs PHP 8.3+, so it lives in `tools/pint` with its own lock file while the package itself supports PHP 8.2.
2. `composer analyse` runs PHPStan at level 8.
3. `composer test` runs the Pest suite.
4. `composer self-scan` scans this repository with itself and fails on any finding.

Fix style with `composer lint`. It uses the exact Pint version pinned in `tools/pint/composer.lock`, which is the one CI uses. If your editor or an agent formats files for you, point it at `tools/pint/vendor/bin/pint` rather than a global install, since another version can format the same file differently and fail CI.

CI also runs the tests on PHP 8.2 to 8.5 and once with the lowest allowed dependency versions. If you use syntax or functions newer than PHP 8.2, run the tests on 8.2 too.

### The pre-push hook

`composer install` points git at the `.githooks` folder. Its `pre-push` hook runs `composer run check` and stops the push when a check fails, so a mistake costs a few seconds locally instead of a failed CI run.

The hook also stops a push when the working tree has uncommitted or untracked files, or when the pushed branch is not the one checked out, because the result would not match what CI sees. Skip it for one push with `git push --no-verify`. If `core.hooksPath` already points somewhere else, `composer install` leaves it alone and tells you how to turn the hook on.

## Adding a rule

A rule is one class, one docs page and some fixture lines. Take `src/Rules/OpenRedirectRule.php` as a model, it is short.

1. **Pick the kind of rule.**
   - `PhpRule` (extend `AbstractPhpRule`): sees every node of every PHP file in one shared traversal. Use `$context->taintOf($expr, Sink::...)` to ask whether an expression carries request input, and `$context->report()` to report.
   - `BladeRule`: gets each Blade template as text.
   - `ProjectRule`: gets the whole project, for env files, `composer.json`, git state or anything that needs several files.

   A class can implement more than one, `AppDebugEnabledRule` reads both `config/app.php` and env files.

2. **Describe it** in `describe()`: a kebab case id, a title, a one sentence summary, severity, typical confidence, the CWE that fits best, the OWASP Top 10:2025 category and a one line fix. Use plain sentences without em dashes or semicolons.

3. **Register it** in `src/Rules/RuleRegistry.php`.

4. **Prove it detects** by adding vulnerable code to `tests/Fixtures/vulnerable-app` with a marker on the line the finding should point at:

   ```php
   return redirect()->away($request->input('next')); // expect: open-redirect
   ```

   Blade uses `{{-- expect: rule-id --}}`, env files use `# expect: rule-id`. Several rules go comma separated on one marker.

5. **Prove it stays quiet** by adding the fixed version of the same code to `tests/Fixtures/safe-app`. The suite fails if any rule reports anything there.

6. **Write the docs page** `docs/rules/<rule-id>.md`. Copy an existing page and keep its sections: what it finds, why it matters, vulnerable code, fixed code, how the scanner decides, ignoring a finding, references. Leave the `<!-- meta:start -->` block empty and run:

   ```bash
   php tools/generate-docs.php
   ```

   It fills in the metadata table on the page and the rule table in the README from the code, so they never drift apart. The test suite checks that they are in sync.

7. **Add unit tests** in `tests/Unit` for edge cases that do not fit the fixtures, with the `scanPhp()` helper from `tests/Pest.php`.

### Keeping false positives down

- Report with high confidence only when input is traced to the sink. Guesses get `Confidence::Low`, which hides them by default.
- Prefer missing a finding over a noisy one. Unknown functions do not carry taint, on purpose.
- Before opening the pull request, run the rule on a few real open source Laravel apps and read every finding. Note what you found in [docs/precision.md](docs/precision.md). If one of them looks like a real vulnerability in someone else's project, report it to that project privately, never in an issue or pull request here.

## False positive and missed vulnerability reports

Use the issue forms. Reduce the code to the smallest snippet that still shows the problem, and never paste code from a private application.

## Renaming the project

The name lives in `src/Brand.php`, `composer.json` and the file name in `bin/`. `php tools/rename.php new-name` updates those and every mention in the docs.

## Reporting security issues

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
