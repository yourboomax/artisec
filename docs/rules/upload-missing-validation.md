# File upload without type or size validation

<!-- meta:start -->

| Rule id                     | Severity | Confidence | CWE                                                                                                        | OWASP Top 10:2025                                                                  |
| --------------------------- | -------- | ---------- | ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `upload-missing-validation` | Medium   | High       | [CWE-434](https://cwe.mitre.org/data/definitions/434.html) Unrestricted Upload of File with Dangerous Type | [A06:2025 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) |

A validation rule accepts a file but does not limit its type (mimes, mimetypes, extensions) or its size (max), so users can upload HTML, SVG with scripts, PHP or huge files.

**Fix in one line:** Add both limits: "required|file|mimes:pdf,jpg,png|max:2048", or File::types(["pdf", "jpg"])->max(2048).

<!-- meta:end -->

## What it finds

Validation rules for an upload field that leave out a limit:

- `file` without `mimes:`, `mimetypes:` or `extensions:` (medium): any file type is accepted
- `file`, `image` or `mimes:` without `max:`, `size:` or `between:` (low): only PHP's `upload_max_filesize` limits the size

It reads `FormRequest::rules()`, `$request->validate()`, `$this->validate()`, `Validator::make()` and `validator()`, with rules written as strings, arrays or `File::types()` and `File::image()` objects.

## Why it matters

Without a type limit, users can upload HTML or SVG with scripts (stored XSS when the file is served from your domain), PHP files (code execution if they land in a folder the web server executes) or files that exploit the library that processes them. Without a size limit, a few large uploads fill the disk.

## Vulnerable code

```php
$request->validate([
    'avatar' => 'required|file',
    'contract' => ['required', 'mimes:pdf'],
]);
```

## Fixed code

```php
use Illuminate\Validation\Rules\File;

$request->validate([
    'avatar' => ['required', File::image()->max(2 * 1024)],
    'contract' => ['required', File::types(['pdf'])->max(10 * 1024)],
]);
```

`mimes` checks the content (via the MIME type PHP detects), not just the extension the client sent.

## How the scanner decides

Only literal rules are judged. When a rule list contains a spread (`...$this->imageRules()`), a variable, a method call on `$this` or a custom rule object, it may restrict the type in a way the scanner cannot see, so the field is skipped. Nested rule sets such as `['create' => ['image' => [...]]]` are read too.

## Ignoring a finding

```php
$request->validate([
    // security-ignore upload-missing-validation -- parsed as CSV in memory, never stored or served
    'import' => 'required|file|max:1024',
]);
```

## References

- [Laravel docs: validating files](https://laravel.com/docs/validation#validating-files)
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
