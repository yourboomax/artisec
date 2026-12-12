# TLS certificate verification disabled

<!-- meta:start -->

| Rule id                     | Severity | Confidence | CWE                                                                                        | OWASP Top 10:2025                                                                                  |
| --------------------------- | -------- | ---------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------- |
| `ssl-verification-disabled` | High     | High       | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) Improper Certificate Validation | [A07:2025 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/) |

An HTTP client, curl handle or stream context accepts any certificate, so anyone on the network path can read and change the traffic, API keys included.

**Fix in one line:** Remove the option. If the server uses a private CA, point verify at that CA bundle ("verify" => storage_path("certs/ca.pem")) instead of turning checks off.

<!-- meta:end -->

## What it finds

- `Http::withoutVerifying()`
- `'verify' => false` in HTTP client options (high confidence inside `withOptions()`, `new Client()` and request calls, medium elsewhere)
- `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false)` and `CURLOPT_SSL_VERIFYHOST` set to 0 or false, also inside `curl_setopt_array()` arrays
- `'verify_peer' => false`, `'verify_peer_name' => false` and `'allow_self_signed' => true` in stream contexts and mail or database configs

## Why it matters

Without certificate checks, anyone between your server and the API (a compromised router, a cloud neighbour, a malicious Wi-Fi at a developer's desk) can present any certificate, read the traffic and change it. That traffic usually carries API keys, payment data and webhook secrets. It is often added once to get past a local error and then forgotten.

## Vulnerable code

```php
Http::withOptions(['verify' => false])->post('https://partner.example.test/orders', $order);

curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false);
```

## Fixed code

```php
// Private CA: trust that CA explicitly instead of trusting everyone.
Http::withOptions(['verify' => storage_path('certs/partner-ca.pem')])->post('https://partner.example.test/orders', $order);
```

If the error only happens locally, fix the local CA bundle (`curl.cainfo` and `openssl.cafile` in php.ini) rather than the code.

## How the scanner decides

Literal `false`, `0` and `true` values in the places above. Values from config or env are not judged.

## Ignoring a finding

```php
// security-ignore ssl-verification-disabled -- talks to the printer on the local network, which only has a self signed cert
Http::withoutVerifying()->post('https://192.168.1.20/print', $job);
```

## References

- [Laravel docs: HTTP client options](https://laravel.com/docs/http-client#guzzle-options)
- [Guzzle docs: verify option](https://docs.guzzlephp.org/en/stable/request-options.html#verify)
- [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
