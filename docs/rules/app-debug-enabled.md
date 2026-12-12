# Debug mode in production

<!-- meta:start -->

| Rule id             | Severity | Confidence | CWE                                                                          | OWASP Top 10:2025                                                                                      |
| ------------------- | -------- | ---------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `app-debug-enabled` | High     | High       | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) Active Debug Code | [A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) |

APP_DEBUG=true or APP_ENV=local in a production env file, or debug hardcoded to true in config/app.php. Error pages then show stack traces, queries and environment values such as database passwords and APP_KEY.

**Fix in one line:** Set APP_ENV=production and APP_DEBUG=false on the server, and keep config/app.php as 'debug' => (bool) env('APP_DEBUG', false).

<!-- meta:end -->

## What it finds

- `APP_DEBUG=true` in a production env file: `.env.production`, `.env.prod`, `.env.live`, `.env.staging`, or a `.env` that says `APP_ENV=production`
- `APP_ENV=local` (or `development`, `testing`) in a file named for production
- `'debug' => true` hardcoded in `config/app.php`, or `env('APP_DEBUG', true)`, which turns debug on when the variable is missing
- a committed `.env` with `APP_DEBUG=true`, since that file tends to get deployed as it is

## Why it matters

With debug on, every error page shows the stack trace, the SQL that failed, request data and, depending on the error page, environment variables such as `DB_PASSWORD` and `APP_KEY`. Errors are easy to trigger on purpose. Several Laravel versions with debug on also had remote code execution bugs in the error page itself (CVE-2021-3129 in Ignition).

## Vulnerable code

```ini
# .env.production
APP_ENV=local
APP_DEBUG=true
```

```php
// config/app.php
'debug' => true,
```

## Fixed code

```ini
# .env on the production server
APP_ENV=production
APP_DEBUG=false
```

```php
// config/app.php
'debug' => (bool) env('APP_DEBUG', false),
```

## How the scanner decides

Templates (`.env.example`) and development files (`.env.testing`, `.env.dusk.local`, `.env.docker`) are skipped, debug mode is normal there.

## Ignoring a finding

```ini
APP_DEBUG=true # security-ignore app-debug-enabled -- staging behind VPN, never public
```

## References

- [Laravel docs: debug mode](https://laravel.com/docs/configuration#debug-mode)
- [Laravel docs: deployment](https://laravel.com/docs/deployment#debug-mode)
- [NVD: CVE-2021-3129](https://nvd.nist.gov/vuln/detail/CVE-2021-3129)
