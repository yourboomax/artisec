# Weak password hashing

<!-- meta:start -->

| Rule id                 | Severity | Confidence | CWE                                                                                                                    | OWASP Top 10:2025                                                                                |
| ----------------------- | -------- | ---------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `weak-password-hashing` | High     | High       | [CWE-916](https://cwe.mitre.org/data/definitions/916.html) Use of Password Hash With Insufficient Computational Effort | [A04:2025 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) |

A password goes through md5(), sha1() or hash(). These are built to be fast, so a leaked table is cracked in hours with a GPU.

**Fix in one line:** Hash with Hash::make() (bcrypt or argon2) and verify with Hash::check(). Rehash old md5 or sha1 hashes when users log in next.

<!-- meta:end -->

## What it finds

`md5()`, `sha1()`, `crc32()`, `hash()` and `hash_hmac()` applied to a value whose name says it is a password: `$password`, `$user->newPassword`, `$data['pwd']`, `$request->input('password')` and similar.

## Why it matters

MD5 and SHA family hashes are built to be fast, billions per second on one GPU. When the users table leaks, most passwords are cracked within hours, and a salt does not change that much. Password hashes must be slow on purpose, which is what bcrypt and Argon2 do.

## Vulnerable code

```php
$user->password = md5($request->input('password'));

if (sha1($request->password) === $user->password) {
    Auth::login($user);
}
```

## Fixed code

```php
use Illuminate\Support\Facades\Hash;

$user->password = Hash::make($request->input('password'));

if (Hash::check($request->password, $user->password)) {
    Auth::login($user);
}
```

With the `hashed` cast on the model (`'password' => 'hashed'`), assigning the plain password is enough. To move old MD5 hashes over, check the old hash once at login and store `Hash::make()` of the password right away.

## How the scanner decides

Names are matched on the last word: `password`, `passwd`, `pwd`, `passphrase`, `passcode`, `pin`. Tokens such as `$resetToken` are not passwords and hashing them with SHA-256 is fine. Files that talk to the Have I Been Pwned range API are skipped, since that API needs a SHA-1 prefix by design.

## Ignoring a finding

```php
// security-ignore weak-password-hashing -- legacy import check, rehashed with Hash::make right after
$matches = hash_equals($legacy->hash, md5($legacy->salt.$password));
```

## References

- [Laravel docs: hashing](https://laravel.com/docs/hashing)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
