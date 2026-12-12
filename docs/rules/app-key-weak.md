# Missing, weak or shared APP_KEY

<!-- meta:start -->

| Rule id        | Severity | Confidence | CWE                                                                                            | OWASP Top 10:2025                                                                                |
| -------------- | -------- | ---------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `app-key-weak` | High     | High       | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) Use of Hard-coded Cryptographic Key | [A04:2025 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) |

APP_KEY signs and encrypts cookies, sessions and signed URLs. A missing, short, default or published key lets an attacker forge them, and on many Laravel versions a known key leads to remote code execution through unserialize.

**Fix in one line:** Run "php artisan key:generate" on each server, keep the key only in that server's .env, and leave APP_KEY= empty in .env.example. If a key was ever committed, rotate it (Laravel 11+ supports APP_PREVIOUS_KEYS for a smooth switch).

<!-- meta:end -->

## What it finds

- a well known default key such as `SomeRandomString` (critical)
- a key shorter than the cipher needs: 32 random bytes for AES-256-CBC
- an `APP_KEY` in a real env file that is committed to git (critical)
- a generated key in `.env.example` or another template, so every install shares it
- a key hardcoded in `config/app.php`, directly or as the `env('APP_KEY', '...')` fallback
- an empty key in a production env file

Test and local env files such as `.env.testing` and `.env.dusk.local` are skipped, throwaway keys are normal there.

## Why it matters

`APP_KEY` encrypts and signs cookies, sessions, signed URLs and anything you pass to `encrypt()`. With the key an attacker can forge any of them: log in as another user through a session cookie, create signed download links, and on Laravel versions that unserialize cookie values, run code on the server. Research by Synacktiv and GitGuardian found hundreds of live apps using keys that were published in public repositories.

## Vulnerable code

```ini
# .env.example, committed
APP_KEY=base64:q1VKx8T6m2r3J3x0iNw0Qe9p3mUj0yTq8rWm1f0bZ0s=
```

```php
// config/app.php
'key' => env('APP_KEY', 'base64:Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE='),
```

## Fixed code

```ini
# .env.example
APP_KEY=
```

```php
// config/app.php
'key' => env('APP_KEY'),
'previous_keys' => [...array_filter(explode(',', (string) env('APP_PREVIOUS_KEYS', '')))],
```

Run `php artisan key:generate` on each server. If a key was ever shared, rotate it: Laravel 11 and newer decrypt with `APP_PREVIOUS_KEYS` while new data uses the new key, so users stay logged in.

## How the scanner decides

Env files are read line by line without loading them. In templates, only values that look generated (a `base64:` prefix or high entropy) count, so placeholders like `SomeRandomString` in `.env.example` are left alone. Whether a file is committed comes from `git ls-files` in the scanned project.

## Ignoring a finding

```ini
# security-ignore app-key-weak -- demo container key, the image is never deployed
APP_KEY=base64:...
```

## References

- [Laravel docs: encryption and key rotation](https://laravel.com/docs/encryption#gracefully-rotating-encryption-keys)
- [Synacktiv: Laravel APP_KEY leakage analysis](https://www.synacktiv.com/en/publications/laravel-appkey-leakage-analysis)
