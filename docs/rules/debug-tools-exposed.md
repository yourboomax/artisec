# Debug tools exposed in production

<!-- meta:start -->

| Rule id               | Severity | Confidence | CWE                                                                          | OWASP Top 10:2025                                                                                      |
| --------------------- | -------- | ---------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `debug-tools-exposed` | High     | High       | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) Active Debug Code | [A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) |

Debugbar, Telescope, Horizon, Ignition or a similar developer tool is switched on for everyone or shipped to production, which exposes queries, sessions, environment values and sometimes code execution.

**Fix in one line:** Install debug packages with --dev, keep their "enabled" settings tied to env variables that are false in production, and make dashboard gates check for specific admin users.

<!-- meta:end -->

## What it finds

- `'enabled' => true` hardcoded in `config/debugbar.php`
- `'enable_runnable_solutions' => true` in `config/ignition.php`
- `DEBUGBAR_ENABLED=true`, `IGNITION_ENABLE_RUNNABLE_SOLUTIONS=true` or `CLOCKWORK_ENABLE=true` in a production env file
- a dashboard gate that always says yes: `Gate::define('viewTelescope', fn () => true)`, the same for Horizon, Pulse and Log Viewer, and `Telescope::auth(fn () => true)`
- `barryvdh/laravel-debugbar`, `itsgoingd/clockwork`, `spatie/laravel-web-tinker` or `facade/ignition` in `require` instead of `require-dev`

## Why it matters

Debugbar and Clockwork show every query with its bindings, session contents and request headers. Telescope records requests, exceptions, mail and jobs. Web Tinker runs PHP in the browser. Open to everyone, each of these turns a production site into a data leak, and Telescope or Horizon with a gate that returns true is one of the most common findings in Laravel pentests.

## Vulnerable code

```php
// app/Providers/TelescopeServiceProvider.php
protected function gate(): void
{
    Gate::define('viewTelescope', fn ($user = null) => true);
}
```

## Fixed code

```php
protected function gate(): void
{
    Gate::define('viewTelescope', fn (User $user) => in_array($user->email, config('telescope.admins'), true));
}
```

```bash
composer remove barryvdh/laravel-debugbar && composer require --dev barryvdh/laravel-debugbar
```

## How the scanner decides

Literal `true` values and callbacks whose only statement returns `true`. Settings read from env variables are judged in the env files instead. Telescope in `require` is fine, it is meant to run in production behind its gate.

## Ignoring a finding

```php
// security-ignore debug-tools-exposed -- internal tool, the whole app sits behind the company VPN
Gate::define('viewHorizon', fn () => true);
```

## References

- [Laravel docs: Telescope dashboard authorization](https://laravel.com/docs/telescope#dashboard-authorization)
- [Laravel docs: Horizon dashboard authorization](https://laravel.com/docs/horizon#dashboard-authorization)
- [Laravel Debugbar](https://github.com/barryvdh/laravel-debugbar)
