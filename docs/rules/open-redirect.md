# Open redirect

<!-- meta:start -->

| Rule id         | Severity | Confidence | CWE                                                                                                            | OWASP Top 10:2025                                                                              |
| --------------- | -------- | ---------- | -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `open-redirect` | Medium   | High       | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) URL Redirection to Untrusted Site ('Open Redirect') | [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) |

The redirect target comes from user input, so a link on your domain can send visitors to a phishing site, or leak OAuth codes and tokens in the URL.

**Fix in one line:** Redirect to a named route, or check the target against an allow list of hosts. For "return to" links, accept only paths that start with a single "/".

<!-- meta:end -->

## What it finds

A redirect whose target comes from the request: `redirect($url)`, `redirect()->to($url)`, `redirect()->away($url)`, `Redirect::to()`, `Redirect::away()`, `response()->redirectTo()`, `new RedirectResponse($url)` and `header('Location: '.$url)`.

## Why it matters

`https://your-shop.test/login?next=https://your-sh0p.test/login` looks trustworthy in an email because it starts with your domain. After login the victim lands on a copy of your site that asks for their password again. Open redirects also leak OAuth codes and tokens when they sit in a callback flow.

## Vulnerable code

```php
public function afterLogin(Request $request)
{
    return redirect()->to($request->input('next', '/dashboard'));
}
```

## Fixed code

```php
public function afterLogin(Request $request)
{
    $next = $request->input('next', '/dashboard');

    // A local path: one leading slash, not two, and no backslash tricks.
    if (! is_string($next) || ! preg_match('#^/(?![/\\\\])#', $next)) {
        $next = '/dashboard';
    }

    return redirect()->to($next);
}
```

Laravel's `redirect()->intended()` already stores the target in the session instead of the URL, which is often the simpler fix.

## How the scanner decides

Taint tracking from the request. Targets whose start is fixed are not reported: a literal path such as `'/account?tab='.$tab`, a full URL with a fixed host, or a `route()` or `url()` call. A route parameter after a single `/` is fine too, because route parameters cannot contain slashes by default. `parse_url()` or an allow list check on the variable counts as validation.

## Ignoring a finding

```php
// security-ignore open-redirect -- $target is the signed URL Stripe gave us
return redirect()->away($target);
```

## References

- [OWASP Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [Laravel docs: redirects](https://laravel.com/docs/redirects)
