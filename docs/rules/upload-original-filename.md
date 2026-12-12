# Upload stored under the client file name

<!-- meta:start -->

| Rule id                    | Severity | Confidence | CWE                                                                                            | OWASP Top 10:2025                                                                  |
| -------------------------- | -------- | ---------- | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `upload-original-filename` | High     | High       | [CWE-73](https://cwe.mitre.org/data/definitions/73.html) External Control of File Name or Path | [A06:2025 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) |

An upload is saved with the name or extension the client sent (getClientOriginalName(), getClientOriginalExtension()). In a public folder a file called shell.php becomes code the web server runs.

**Fix in one line:** Let Laravel pick the name with $file->store("avatars") or use $file->hashName(), and take the extension from $file->extension(), which comes from the file content. Keep uploads on a private disk and serve them through a controller.

<!-- meta:end -->

## What it finds

`storeAs()`, `storePubliclyAs()`, `move()` and `putFileAs()` with a file name built from `getClientOriginalName()` or `getClientOriginalExtension()`:

- **High severity:** the destination is public, for example `move(public_path(...))`, a relative path (resolved from `public/` during a web request), the `public` disk or `storePubliclyAs()`
- **Low severity:** a private destination, where the risk is overwriting other files and trusting the extension

## Why it matters

The client chooses the name and the extension. Saved under `public/uploads` as `shell.php`, the file is code the web server runs on the next request. Even when the type is validated, `photo.php.jpg` style tricks and server specific handlers (`.phtml`, `.phar`, `.htaccess`) have a long history. Original names also collide, so one user's upload replaces another's.

## Vulnerable code

```php
$file = $request->file('avatar');
$file->move(public_path('uploads'), $file->getClientOriginalName());
```

## Fixed code

```php
$path = $request->file('avatar')->store('avatars'); // random name, private disk

// If the name must be kept for display, store it in the database instead:
$upload = Upload::create([
    'path' => $path,
    'original_name' => $request->file('avatar')->getClientOriginalName(),
]);
```

`store()` and `hashName()` pick a random name, and `extension()` comes from the file content rather than from the client. Serve private files through a controller that checks access.

## How the scanner decides

The client file name is tracked as its own kind of taint, through concatenation such as `time().'.'.$file->getClientOriginalExtension()`. `$file->extension()` and `$file->hashName()` end the taint.

## Ignoring a finding

```php
// security-ignore upload-original-filename -- the disk is S3 with public access blocked, names are prefixed with a UUID folder
$file->storeAs($uuid, $file->getClientOriginalName(), 's3');
```

## References

- [Laravel docs: file uploads](https://laravel.com/docs/filesystem#file-uploads)
- [OWASP: Unrestricted File Upload](https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload)
