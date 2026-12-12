# Path traversal

<!-- meta:start -->

| Rule id          | Severity | Confidence | CWE                                                                                                                                     | OWASP Top 10:2025                                                                              |
| ---------------- | -------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `path-traversal` | High     | High       | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) |

A file path built from user input reaches Storage, File, response()->download(), include or a file function, so "../" sequences can read, overwrite or delete files outside the intended folder.

**Fix in one line:** Look the file up by an id from the database instead of a path from the request. If a name is unavoidable, use basename() and check the result against the files you expect.

<!-- meta:end -->

## What it finds

A file path built from request input that reaches:

- `Storage::get()`, `download()`, `put()`, `delete()`, `readStream()`, `path()` and the other path taking methods, on the default disk or `Storage::disk(...)`
- the `File` facade
- `response()->download()` and `response()->file()`
- `readfile()`, `unlink()`, `file_put_contents()`, `file()`, `rename()` and similar functions
- `include` and `require` (critical, since the file runs as PHP)

## Why it matters

`../` climbs out of the intended folder. A download link like `/invoices/download?file=../../.env` hands out the database password and `APP_KEY`, a delete endpoint removes arbitrary files, and an `include` of a log file that contains attacker text is remote code execution.

## Vulnerable code

```php
public function download(Request $request)
{
    return Storage::download('invoices/'.$request->input('file'));
}
```

## Fixed code

```php
public function download(Invoice $invoice)
{
    $this->authorize('view', $invoice);

    return Storage::download($invoice->path);
}
```

Look files up by an id from the database, so the request never carries a path. If a file name from the request is unavoidable, `basename()` it and check the result against the files you expect.

## How the scanner decides

Taint tracking from the request. `basename()` makes a value safe for this rule. Uploaded file objects (`$request->file('x')`) point to PHP's temp file and are not reported, and neither are client file names, because Symfony strips folders from them (see [upload-original-filename](upload-original-filename.md) for the real risk there).

## Ignoring a finding

```php
// security-ignore path-traversal -- $theme was checked against config('themes.allowed') above
return response()->file(resource_path('themes/'.$theme.'/preview.png'));
```

## References

- [OWASP: Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
- [Laravel docs: file storage](https://laravel.com/docs/filesystem)
