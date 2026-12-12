# Insecure session cookie settings

<!-- meta:start -->

| Rule id                   | Severity | Confidence | CWE                                                                                                   | OWASP Top 10:2025                                                                                      |
| ------------------------- | -------- | ---------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `insecure-session-cookie` | Medium   | High       | [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html) Sensitive Cookie Without 'HttpOnly' Flag | [A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) |

The session cookie is readable by JavaScript (http_only false), sent over plain HTTP (secure false) or sent on cross site requests (same_site none), which makes session theft through XSS, sniffing or CSRF easier.

**Fix in one line:** Keep the Laravel defaults: http_only true, same_site "lax", and secure from SESSION_SECURE_COOKIE=true in production.

<!-- meta:end -->

## What it finds

In `config/session.php` and production env files:

- `http_only` false (high): JavaScript can read the session cookie
- `secure` false: the cookie also travels over plain HTTP
- `same_site` `none`: the cookie is sent on requests started by other sites

A hardcoded value is reported with medium or high confidence. A default such as `env('SESSION_SECURE_COOKIE', false)` only applies when the server does not set the variable, so it is reported with low confidence.

## Why it matters

The session cookie is the login. With `http_only` off, any XSS bug can send it to an attacker. With `secure` off, anyone on the network path can read it from a single HTTP request, for example one that a redirect or a mixed content image triggers. With `same_site=none`, the browser drops one of the defenses against CSRF.

## Vulnerable code

```php
// config/session.php
'secure' => false,
'http_only' => false,
'same_site' => 'none',
```

## Fixed code

```php
// config/session.php, the Laravel defaults
'secure' => env('SESSION_SECURE_COOKIE'),
'http_only' => env('SESSION_HTTP_ONLY', true),
'same_site' => env('SESSION_SAME_SITE', 'lax'),
```

```ini
# .env on the production server
SESSION_SECURE_COOKIE=true
```

## How the scanner decides

Only the top level keys of the array that `config/session.php` returns. Templates and development env files are skipped.

## Ignoring a finding

```php
'same_site' => 'none', // security-ignore insecure-session-cookie -- app runs inside a partner iframe, CSRF tokens stay on
```

## References

- [Laravel docs: session configuration](https://laravel.com/docs/session#configuration)
- [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
