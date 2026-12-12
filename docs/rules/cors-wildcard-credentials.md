# CORS allows any origin with credentials

<!-- meta:start -->

| Rule id                     | Severity | Confidence | CWE                                                                                                              | OWASP Top 10:2025                                                                                      |
| --------------------------- | -------- | ---------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `cors-wildcard-credentials` | High     | High       | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) Permissive Cross-domain Policy with Untrusted Domains | [A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) |

config/cors.php allows every origin and also supports credentials. Laravel then echoes back whatever Origin the browser sends, so any website can make logged in requests to your API and read the answers.

**Fix in one line:** List your front end origins in allowed_origins (for example from an env variable), or set supports_credentials to false for a public API.

<!-- meta:end -->

## What it finds

`config/cors.php` with `supports_credentials` true and `allowed_origins` (or `allowed_origins_patterns`) set to `*` or a match everything pattern. An `env()` default of `*` is reported with medium confidence.

## Why it matters

Browsers refuse `Access-Control-Allow-Origin: *` together with credentials, so the CORS middleware Laravel uses (fruitcake/php-cors) does something else: it copies the request's `Origin` header into the response. Every website on the internet then counts as allowed. Any page a logged in user visits can call your API with their cookies and read the answers, their personal data and their CSRF token included.

## Vulnerable code

```php
// config/cors.php
'allowed_origins' => ['*'],
'supports_credentials' => true,
```

## Fixed code

```php
// config/cors.php
'allowed_origins' => explode(',', (string) env('CORS_ALLOWED_ORIGINS', 'https://app.example.test')),
'supports_credentials' => true,
```

A public API that does not need cookies can keep `*` and set `supports_credentials` to false.

## How the scanner decides

Literal values in the array `config/cors.php` returns.

## Ignoring a finding

```php
'allowed_origins' => ['*'], // security-ignore cors-wildcard-credentials -- no route behind this config uses cookies or tokens
```

## References

- [Laravel docs: CORS](https://laravel.com/docs/routing#cors)
- [fruitcake/php-cors](https://github.com/fruitcake/php-cors)
- [PortSwigger Web Security Academy: CORS](https://portswigger.net/web-security/cors)
