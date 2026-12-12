# State changing route without authentication

<!-- meta:start -->

| Rule id              | Severity | Confidence | CWE                                                                                                     | OWASP Top 10:2025                                                                                  |
| -------------------- | -------- | ---------- | ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `route-missing-auth` | Medium   | Low        | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) Missing Authentication for Critical Function | [A07:2025 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/) |

A POST, PUT, PATCH or DELETE route has no auth middleware on the route, its group or its controller, and no authorization call in its action, so anonymous users may be able to change data.

**Fix in one line:** Put the route in a Route::middleware("auth")->group(...), or authorize inside the action with $this->authorize() or Gate::authorize(). Public routes such as webhooks should verify a signature instead.

<!-- meta:end -->

## What it finds

POST, PUT, PATCH and DELETE routes, plus the `store`, `update` and `destroy` actions of resource routes, where no access check is visible on:

- the route (`->middleware('auth')`)
- its groups (`Route::middleware('auth')->group(...)`, `Route::group(['middleware' => ...])`)
- the middleware group the route file is loaded with (`api`, `web` or a custom group), read from `bootstrap/app.php`, `app/Http/Kernel.php` and route service providers
- the controller (`$this->middleware()` in the constructor, the `HasMiddleware` interface, `#[Middleware]` and `#[Authorize]` attributes, a base controller)
- the action itself (`$this->authorize()`, `Gate::`, `abort_if()`, `auth()`, `$request->user()`, a FormRequest whose `authorize()` does more than `return true`)

## Why it matters

A missing `auth` middleware on one route among hundreds is easy to overlook in review and easy to find for an attacker who reads `php artisan route:list` output or guesses REST conventions. The result is anonymous users deleting orders or changing settings.

## Vulnerable code

```php
Route::get('/orders', [OrderController::class, 'index'])->middleware('auth');
Route::delete('/orders/{order}', [OrderController::class, 'destroy']);
```

## Fixed code

```php
Route::middleware('auth')->group(function () {
    Route::get('/orders', [OrderController::class, 'index']);
    Route::delete('/orders/{order}', [OrderController::class, 'destroy']);
});

// and in the controller
public function destroy(Order $order)
{
    $this->authorize('delete', $order);
    $order->delete();
}
```

## How the scanner decides

This rule is a heuristic and always reports with low confidence, so it is hidden by default (`--min-confidence=low` shows it). Middleware counts as an access check when its name or class mentions auth, admin, role, permission, `can:`, `signed`, `verified`, sanctum, passport, jwt, ability or scope. Routes that are public on purpose are skipped by URI (login, register, password, webhook, callback, contact, newsletter, search, checkout and similar) and by controller name (`LoginController`, `WebhookController`). Routes with an explicit `guest` middleware are skipped too.

Laravel also lets packages register routes and middleware at runtime, which a static scan cannot see. Treat each finding as a question for the code review.

## Ignoring a finding

```php
// security-ignore route-missing-auth -- public guestbook, rate limited and moderated
Route::post('/guestbook', [GuestbookController::class, 'store'])->middleware('throttle:5,1');
```

## References

- [Laravel docs: protecting routes](https://laravel.com/docs/authentication#protecting-routes)
- [Laravel docs: authorization](https://laravel.com/docs/authorization)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
