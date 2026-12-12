# CSRF protection skipped with a wildcard

<!-- meta:start -->

| Rule id                   | Severity | Confidence | CWE                                                                                          | OWASP Top 10:2025                                                                              |
| ------------------------- | -------- | ---------- | -------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `csrf-exception-wildcard` | High     | High       | [CWE-352](https://cwe.mitre.org/data/definitions/352.html) Cross-Site Request Forgery (CSRF) | [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) |

A wildcard in the CSRF "except" list switches token checks off for every matching route. Any website can then submit forms there in the name of a logged in user.

**Fix in one line:** List exact webhook paths instead of patterns, and verify those webhooks with a signature. Routes used by your own forms should keep CSRF protection.

<!-- meta:end -->

## What it finds

Patterns with `*` in the CSRF exception list, in every Laravel version style:

- `protected $except = [...]` in `VerifyCsrfToken` (Laravel 10 and older)
- `$middleware->validateCsrfTokens(except: [...])` in `bootstrap/app.php` (Laravel 11 and newer)
- `VerifyCsrfToken::except([...])`

`'*'` on its own turns CSRF protection off for the whole app (high). A prefix such as `'api/*'` or `'stripe/*'` is reported with low confidence and medium severity, since many apps use it for webhooks.

## Why it matters

CSRF protection is what stops a random website from submitting forms to your app with the visitor's session cookie. A wildcard exception covers every route under the prefix, including routes added later by someone who never looked at the exception list.

## Vulnerable code

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->validateCsrfTokens(except: ['payments/*']);
})
```

## Fixed code

```php
->withMiddleware(function (Middleware $middleware) {
    // Exact path, and the webhook controller verifies the provider's signature.
    $middleware->validateCsrfTokens(except: ['payments/webhook']);
})
```

Better still, put webhooks in `routes/api.php` or a route file without the `web` middleware group, so they never needed the exception.

## How the scanner decides

Literal strings in the lists above. Exceptions computed at runtime are not seen.

## Ignoring a finding

```php
$middleware->validateCsrfTokens(except: [
    'hooks/*', // security-ignore csrf-exception-wildcard -- every route under hooks/ checks an HMAC signature
]);
```

## References

- [Laravel docs: CSRF protection](https://laravel.com/docs/csrf)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
