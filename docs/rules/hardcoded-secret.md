# Hardcoded secret

<!-- meta:start -->

| Rule id            | Severity | Confidence | CWE                                                                                      | OWASP Top 10:2025                                                                                  |
| ------------------ | -------- | ---------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `hardcoded-secret` | High     | Medium     | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) Use of Hard-coded Credentials | [A07:2025 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/) |

An API key, password or token is written into code, config or a committed env template. Everyone with access to the repository, its history or a leaked copy can use it.

**Fix in one line:** Rotate the secret first, it is already exposed. Then read it from .env through a config file (env() only inside config/) and keep .env out of git.

<!-- meta:end -->

## What it finds

- **Known token formats, high confidence:** AWS access keys, Stripe live keys, GitHub tokens, Slack tokens and webhooks, Google API keys, SendGrid, Mailgun, Twilio, OpenAI and Anthropic keys, Telegram bot tokens, Midtrans server keys, Xendit keys, private keys in PEM format and Laravel `APP_KEY` values, anywhere in PHP code
- **Credentials by name, medium confidence:** a real looking literal stored under a name such as `password`, `secret`, `token`, `api_key`, `client_secret` or `server_key`, including the default of `env('PAYMENT_SECRET', '...')` and arguments of `Http::withToken()` and `withBasicAuth()`
- **Committed env templates:** real looking secrets in `.env.example` and similar files that are meant to be copied

## Why it matters

Code is copied, forked, pasted into issues, shipped in Docker images and kept forever in git history. A secret in code is shared with everyone who ever has any of those, and bots scan public GitHub for keys within minutes of a push.

## Vulnerable code

```php
// config/services.php
'payment' => [
    'server_key' => env('PAYMENT_SERVER_KEY', 'Prod8f2kQ7xLm4Zt9wRb'),
    'webhook_secret' => 'whk_5f4d3c2b1a0f9e8d7c6b5a4f',
],
```

## Fixed code

```php
// config/services.php
'payment' => [
    'server_key' => env('PAYMENT_SERVER_KEY'),
    'webhook_secret' => env('PAYMENT_WEBHOOK_SECRET'),
],
```

```ini
# .env.example
PAYMENT_SERVER_KEY=
PAYMENT_WEBHOOK_SECRET=
```

Rotate the secret first. Deleting it from the code does not remove it from git history or from the copies that already exist.

## How the scanner decides

Names are split into words (`resetToken` and `reset_token` both give "reset", "token"), and names that describe a credential instead of holding one are skipped: `password_field`, `token_expiry`, `api_key_label` and so on. Values must look real: at least 8 characters, no spaces, letters and digits or high entropy, and not a placeholder (`your-api-key`, `changeme`, `secret`, `null`), an env variable name, a config key, a path, a URL or a validation rule string. Seeders, factories and translation files are skipped for the name based check, known token formats are reported everywhere.

## Ignoring a finding

```php
// security-ignore hardcoded-secret -- Stripe's documented test key, not a credential
'test_key' => 'pk_test_TYooMQauvdEDq54NiTphI7jx',
```

## References

- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [Laravel docs: environment configuration](https://laravel.com/docs/configuration#environment-configuration)
- [GitHub docs: removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
