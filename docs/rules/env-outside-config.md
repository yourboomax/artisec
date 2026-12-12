# env() used outside config files

<!-- meta:start -->

| Rule id              | Severity | Confidence | CWE                                                                                              | OWASP Top 10:2025                                                                                                              |
| -------------------- | -------- | ---------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `env-outside-config` | Low      | High       | [CWE-636](https://cwe.mitre.org/data/definitions/636.html) Not Failing Securely ('Failing Open') | [A10:2025 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) |

After "php artisan config:cache" Laravel stops reading .env, so env() outside config/ returns null in production. A null secret or flag can quietly switch a check off, such as a webhook signature compared against null.

**Fix in one line:** Read the variable once in a config file ('secret' => env('WEBHOOK_SECRET')) and use config('services.webhook.secret') everywhere else.

<!-- meta:end -->

## What it finds

`env()` calls in controllers, models, services, routes, Blade templates and anywhere else outside the config folder. Files that only return an array count as config wherever they live, so apps that moved their config (BookStack keeps it in `app/Config`) are fine. `bootstrap/` is skipped.

## Why it matters

`php artisan config:cache` merges all config files into one cached file, and from then on Laravel does not load `.env` at all. Every `env()` outside config returns `null` in production, while it works on every developer machine. When the value is a secret or a switch, the failure is silent and fails open: a webhook check like `hash_equals(env('WEBHOOK_SECRET'), $signature)` compares against an empty string, and `if (env('MAINTENANCE')) abort(503)` simply never fires.

## Vulnerable code

```php
public function handle(Request $request)
{
    $expected = hash_hmac('sha256', $request->getContent(), env('WEBHOOK_SECRET'));

    abort_unless(hash_equals($expected, (string) $request->header('X-Signature')), 403);
}
```

## Fixed code

```php
// config/services.php
'webhook' => ['secret' => env('WEBHOOK_SECRET')],

// the controller
$secret = config('services.webhook.secret');
abort_if(blank($secret), 500, 'Webhook secret is not configured.');

$expected = hash_hmac('sha256', $request->getContent(), $secret);
abort_unless(hash_equals($expected, (string) $request->header('X-Signature')), 403);
```

## How the scanner decides

Every `env()` call outside config is reported, with low severity. In Blade, `@env('local')` is a directive and not the helper, so it is skipped.

## Ignoring a finding

```php
// security-ignore env-outside-config -- only used by the test suite, never with a cached config
$version = env('X_API_VERSION');
```

## References

- [Laravel docs: configuration caching](https://laravel.com/docs/configuration#configuration-caching)
