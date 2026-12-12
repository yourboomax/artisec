# Predictable random values for secrets

<!-- meta:start -->

| Rule id               | Severity | Confidence | CWE                                                                                                                            | OWASP Top 10:2025                                                                                |
| --------------------- | -------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| `insecure-randomness` | Medium   | Medium     | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) | [A04:2025 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) |

A token, OTP, password or reset code comes from rand(), mt_rand(), uniqid() or microtime(). Their output can be predicted or brute forced, so an attacker can guess the secret.

**Fix in one line:** Use Str::random(40) for tokens, random_int(100000, 999999) for numeric codes, or bin2hex(random_bytes(32)). They read from the operating system CSPRNG.

<!-- meta:end -->

## What it finds

`rand()`, `mt_rand()`, `uniqid()`, `microtime()`, `lcg_value()`, `str_shuffle()`, `array_rand()` and `shuffle()` producing a value stored under a name that guards something: token, secret, OTP, nonce, salt, password, PIN, reset or verification code, coupon or voucher. Also through hashing, as in `md5(uniqid())`.

## Why it matters

`mt_rand()` is a Mersenne Twister. After observing some outputs, or by brute forcing its 32 bit seed, an attacker can predict the next values. `uniqid()` is the current time in hex. A password reset token made from either can be guessed, and a 6 digit OTP from `rand()` gives no more protection than the rate limit in front of it.

## Vulnerable code

```php
$user->api_token = md5(uniqid());
$code = rand(100000, 999999);
$password = str_shuffle('abcdefghjkmnpqrstuvwxyz23456789');
```

## Fixed code

```php
use Illuminate\Support\Str;

$user->api_token = Str::random(60);
$code = random_int(100000, 999999);
$password = Str::password(16);
```

`Str::random()`, `random_int()` and `random_bytes()` read from the operating system's cryptographically secure generator.

## How the scanner decides

The value has to end up in a variable, property, array key or return value of a function whose name contains one of the words above. Names that mark something harmless win: `$countryCode`, `$retryDelay`, `$cacheKey`, `$colorCode`. When the weak value only sizes something strong, as in `Str::random(mt_rand(5, 9))`, it is not reported.

## Ignoring a finding

```php
// security-ignore insecure-randomness -- display only order number, the real lookup uses a UUID
$order->code = mt_rand(1000, 9999);
```

## References

- [PHP manual: random_int](https://www.php.net/manual/en/function.random-int.php)
- [OWASP: Insecure Randomness](https://owasp.org/www-community/vulnerabilities/Insecure_Randomness)
