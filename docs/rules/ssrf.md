# Server side request forgery

<!-- meta:start -->

| Rule id | Severity | Confidence | CWE                                                                                           | OWASP Top 10:2025                                                                              |
| ------- | -------- | ---------- | --------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `ssrf`  | High     | High       | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) Server-Side Request Forgery (SSRF) | [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) |

The server fetches a URL that comes from user input, so an attacker can reach internal services, cloud metadata endpoints (169.254.169.254) or local files.

**Fix in one line:** Keep the scheme and host in code and let input choose only a path or an id. If users must give full URLs, allow list the hosts and block private, loopback and link local addresses after DNS resolution.

<!-- meta:end -->

## What it finds

The server fetching a URL that comes from the request:

- the `Http` client: `Http::get($url)`, `Http::withToken(...)->post($url)`, `Http::baseUrl($url)` and `send()`
- `file_get_contents()`, `fopen()`, `curl_init()`, `curl_setopt($ch, CURLOPT_URL, ...)`, `get_headers()`, `getimagesize()` and other functions that accept URLs
- Guzzle: `new Client(['base_uri' => $url])` and `$client->request('GET', $url)`

## Why it matters

The request comes from inside your network. An attacker who controls the URL can reach the cloud metadata service (`http://169.254.169.254/` hands out temporary cloud credentials), admin panels bound to localhost, Redis or Elasticsearch without authentication, and with `file_get_contents()` even `file:///etc/passwd`. Link previews, webhook testers, "import from URL" and avatar URL fields are the usual places.

## Vulnerable code

```php
public function preview(Request $request)
{
    $response = Http::timeout(5)->get($request->input('url'));

    return ['title' => $this->titleOf($response->body())];
}
```

## Fixed code

```php
public function preview(PreviewRequest $request)
{
    $url = $request->validated('url');
    $host = parse_url($url, PHP_URL_HOST);

    abort_unless(in_array($host, config('previews.allowed_hosts'), true), 422);

    $response = Http::timeout(5)->withoutRedirecting()->get($url);

    return ['title' => $this->titleOf($response->body())];
}
```

When any public URL must be allowed, resolve the host, reject private, loopback and link local ranges, and pin the resolved IP for the request, since a DNS answer can change between the check and the fetch.

## How the scanner decides

Taint tracking from the request. A URL whose scheme and host are fixed in code is not reported: `"https://api.example.test/users/".$id`. The literal has to reach the slash after the host, because `"https://api.example.test".$input` with `@evil.test` as input moves the request to another host. URLs built from `config()`, `url()` or `route()` count as fixed too, also after they are stored in a variable.

## Ignoring a finding

```php
// security-ignore ssrf -- only reachable by super admins, the hook URL is their own system
Http::post($settings->webhook_url, $payload);
```

## References

- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [PortSwigger Web Security Academy: SSRF](https://portswigger.net/web-security/ssrf)
