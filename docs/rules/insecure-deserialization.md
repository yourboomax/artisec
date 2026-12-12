# Unserialize of user input

<!-- meta:start -->

| Rule id                    | Severity | Confidence | CWE                                                                                          | OWASP Top 10:2025                                                                                                          |
| -------------------------- | -------- | ---------- | -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `insecure-deserialization` | Critical | High       | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) Deserialization of Untrusted Data | [A08:2025 Software or Data Integrity Failures](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/) |

unserialize() on user input lets an attacker create objects of any loaded class. With the gadget chains known for Laravel and its dependencies that is remote code execution.

**Fix in one line:** Use json_decode() for data that crosses a trust boundary. If you must unserialize, pass ["allowed_classes" => false].

<!-- meta:end -->

## What it finds

- `unserialize()` and `igbinary_unserialize()` on request input, cookies included
- `decrypt()` on request input, at low severity: Laravel's `decrypt()` unserializes after it checks the MAC, so it is only exploitable once the `APP_KEY` leaks

## Why it matters

`unserialize()` creates objects of whatever class the payload names and then runs their magic methods (`__wakeup()`, `__destruct()`, `__toString()`). Laravel and its usual dependencies contain several published gadget chains ([phpggc](https://github.com/ambionics/phpggc) lists them), so a crafted string ends in remote code execution. Older Laravel versions stored `unserialize()`d data in cookies, which is why a leaked `APP_KEY` alone has been enough to take over servers.

## Vulnerable code

```php
public function restore(Request $request)
{
    $cart = unserialize(base64_decode($request->cookie('cart')));

    return view('cart', ['cart' => $cart]);
}
```

## Fixed code

```php
public function restore(Request $request)
{
    $cart = json_decode((string) $request->cookie('cart'), true) ?? [];

    return view('cart', ['cart' => $cart]);
}
```

Use JSON for anything that crosses a trust boundary. For values you encrypt yourself, use `encryptString()` and `decryptString()`, which do not serialize. If you truly must unserialize, pass `['allowed_classes' => false]`.

## How the scanner decides

Taint tracking from the request, including through `base64_decode()`, `gzuncompress()` and similar helpers. Calls with `allowed_classes => false` are still reported, at low severity, because the parser itself stays exposed.

## Ignoring a finding

```php
// security-ignore insecure-deserialization -- payload is signed with a separate HMAC key checked above
$data = unserialize($payload, ['allowed_classes' => false]);
```

## References

- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [PHP manual: unserialize, see the warning box](https://www.php.net/manual/en/function.unserialize.php)
- [Synacktiv: Laravel APP_KEY leakage to RCE](https://www.synacktiv.com/en/publications/laravel-appkey-leakage-analysis)
