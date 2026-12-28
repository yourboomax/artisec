<p align="center">
  <img src="docs/assets/logo.svg" width="155" alt="Artisec · Ikhtisar">
</p>

# Artisec · Ikhtisar

Artisec menganalisis kode Laravel secara statis dan menyajikan laporan untuk membantu tim menentukan prioritas perbaikan.

![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-215a78) ![Laravel](https://img.shields.io/badge/Laravel-663b90) ![SARIF](https://img.shields.io/badge/SARIF-106251)

**[PRD dan status fitur](docs/PRD.md) · [Diagram sistem](docs/DIAGRAM.md) · [Dokumentasi](#dokumentasi)**

## Ringkasan PRD

Tingkat keparahan menunjukkan dampak jika temuan benar. Tingkat keyakinan menunjukkan seberapa kuat buktinya. Tinjau keduanya sebelum memutuskan perbaikan.

- **Temuan:** Sertakan lokasi dan saran perbaikan.
- **Keyakinan:** Pisahkan keyakinan dari dampak.
- **Laporan:** Sediakan keluaran konsol, JSON, Markdown dan SARIF.

## Arsitektur

```mermaid
flowchart LR
    N0[Analisis statis] --> N1[Temuan] --> N2[Laporan] --> N3[Tinjauan]
```

[Lihat arsitektur, alur pengguna dan Struktur data](docs/DIAGRAM.md).

## Dokumentasi

- [Kebutuhan produk](docs/PRD.md) · [Diagram dan alur](docs/DIAGRAM.md)
- [Kontribusi](CONTRIBUTING.md) · [Keamanan](SECURITY.md) · [Lisensi](LICENSE)

## Menjalankan secara lokal

Untuk membaca dokumentasi, buka pratinjau Markdown dan [contoh tampilan konsol](docs/images/console.svg). Tidak perlu menjalankan aplikasi lain.

Ikuti [panduan kontribusi](CONTRIBUTING.md) bila menyiapkan lingkungan pengembangan sendiri.

## Struktur folder

| Lokasi | Isi |
| --- | --- |
| `src/Report/` | Format laporan |
| `docs/` | Dokumentasi dan ilustrasi |
| `tests/` | Skenario pengujian |

## Pengujian

Bandingkan representasi temuan yang sama dalam beberapa format menggunakan data sintetis. Laporkan masalah sensitif melalui [kebijakan keamanan](SECURITY.md).

---

# Artisec

[![CI](https://github.com/yourboomax/artisec/actions/workflows/ci.yml/badge.svg)](https://github.com/yourboomax/artisec/actions/workflows/ci.yml)
[![PHP](https://img.shields.io/badge/PHP-8.2%20to%208.5-777bb4)](composer.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![OWASP Top 10:2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-black)](https://top10.owasp.org/2025/)

A static security scanner built for Laravel. It reads your code the way PHP does (an AST from [nikic/php-parser](https://github.com/nikic/PHP-Parser), not regular expressions), follows request input through your controllers, and tells you where it ends up in raw SQL, shell commands, redirects, file paths, HTML and models.

Every finding comes with the file and line, a severity, a confidence, a fix, the CWE, the OWASP Top 10:2025 category and a page that explains the bug with vulnerable and fixed code.

![Console output of a scan](docs/images/console.svg)

Bahasa Indonesia: [lihat bagian di bawah](#bahasa-indonesia).

## Why another scanner

General purpose PHP scanners do not know that `$request->all()` is every form field at once, that `{!! !!}` skips escaping, that `orderByRaw()` takes SQL, that `env()` returns null once the config is cached, or that Telescope with a gate that returns `true` is a data leak. This one does.

- **Laravel aware taint tracking.** Sources are typed `Request` and `FormRequest` parameters, `request()`, the `Request` facade, `$this` inside a FormRequest, public Livewire properties, route parameters and superglobals. Validation rules count too: a field validated as `integer`, `uuid` or `in:...` is no longer a threat for SQL injection.
- **Low noise by default.** Each finding has a confidence. Heuristics are marked low confidence and hidden unless you ask for them. The rules were tuned against six large open source Laravel apps, see [precision notes](docs/precision.md).
- **Built for CI.** Console, JSON, SARIF (GitHub code scanning) and Markdown output, a baseline for existing findings, inline ignore comments and an exit code threshold.
- **Safe to run on code you do not trust.** The scanner never executes the scanned project: the config is JSON, not PHP, and `composer audit` runs with plugins and scripts disabled.

## Quick start

Inside a Laravel app:

```bash
composer require --dev yourboomax/artisec
vendor/bin/artisec scan
```

On any Laravel project without adding it as a dependency:

```bash
composer global require yourboomax/artisec
artisec scan /path/to/laravel-app
```

Or from a clone of this repository:

```bash
git clone https://github.com/yourboomax/artisec.git
cd artisec && composer install
php bin/artisec scan /path/to/laravel-app
```

Requires PHP 8.2 or newer to run. The app you scan can be any Laravel version the PHP parser understands, Laravel 5 included.

## Usage

```text
vendor/bin/artisec scan [path] [options]

  -f, --format=FORMAT         console (default), json, sarif or markdown
  -o, --output=FILE           write the report to a file (a console summary still goes to stderr)
  -c, --config=FILE           config file (default: artisec.json in the project root)
  -b, --baseline=FILE         ignore findings listed in this baseline
      --generate-baseline     write every current finding to the baseline and exit 0
      --fail-on=SEVERITY      exit 1 when an issue is this severe or worse (default: high, or "none")
      --min-confidence=LEVEL  hide findings below this confidence (default: medium)
  -r, --rule=ID               run only this rule (repeatable)
      --skip-rule=ID          skip this rule (repeatable)
      --no-audit              skip composer audit

vendor/bin/artisec rules     list every rule
```

Exit codes: `0` when nothing reaches `--fail-on`, `1` when something does, `2` on errors such as a bad option or an unreadable config.

### Confidence

| Confidence | Meaning                                                                                          | Shown by default            |
| ---------- | ------------------------------------------------------------------------------------------------ | --------------------------- |
| High       | Request input was traced into the sink, or the config value is unambiguous                       | yes                         |
| Medium     | Input from a URL parameter or a Livewire property, or a pattern that is risky in most apps       | yes                         |
| Low        | A heuristic worth a look during a review, such as `{!! $var !!}` or a route without visible auth | with `--min-confidence=low` |

### Ignoring a finding

Put a comment on the line, or on the line above it. Name the rule and give a reason after `--`:

```php
// security-ignore sql-injection -- $column comes from the SORTABLE allow list
$query->orderByRaw($column.' DESC');
```

```blade
{{-- security-ignore blade-unescaped-output -- sanitized with HTMLPurifier in the model --}}
{!! $post->body_html !!}
```

```ini
APP_DEBUG=true # security-ignore app-debug-enabled -- staging behind VPN
```

### Baseline

Adopting the scanner on an existing app? Accept today's findings and only fail on new ones:

```bash
vendor/bin/artisec scan --generate-baseline
git add artisec-baseline.json
```

The baseline file in the project root is picked up automatically. Entries are matched by rule, file and the code on the line, not by line number, so they survive edits above them.

### Configuration

Optional, in `artisec.json` in the project root:

```json
{
  "paths": ["app", "routes", "config", "resources/views", "bootstrap"],
  "exclude": ["tests", "app/Legacy"],
  "rules": {
    "env-outside-config": false,
    "mass-assignment": { "severity": "critical" }
  },
  "fail_on": "high",
  "min_confidence": "medium",
  "baseline": "artisec-baseline.json",
  "composer_audit": true
}
```

| Key              | Default       | Meaning                                                                                                                    |
| ---------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `paths`          | whole project | only scan these folders                                                                                                    |
| `exclude`        | `["tests"]`   | paths or glob patterns to skip. `vendor`, `node_modules`, `storage`, `bootstrap/cache` and build output are always skipped |
| `rules`          | all on        | `false` turns a rule off, `{"severity": "..."}` changes its severity                                                       |
| `fail_on`        | `high`        | `critical`, `high`, `medium`, `low`, `info` or `none`                                                                      |
| `min_confidence` | `medium`      | `high`, `medium` or `low`                                                                                                  |
| `baseline`       | none          | baseline file, relative to the project root                                                                                |
| `composer_audit` | `true`        | run `composer audit` when `composer.lock` exists                                                                           |

## CI usage

### GitHub Actions with code scanning

Findings show up in the Security tab and as annotations on pull requests. Copy [examples/github-actions/security-scan.yml](examples/github-actions/security-scan.yml) into `.github/workflows/`:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
      - run: composer install --no-interaction --no-progress
      - run: vendor/bin/artisec scan --format=sarif --output=security.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: security.sarif
```

Or use the repository as an action without touching `composer.json`, see [examples/github-actions/security-scan-action.yml](examples/github-actions/security-scan-action.yml):

```yaml
- uses: yourboomax/artisec@v0.1.0
  with:
    fail-on: high
```

### Other CI systems

```bash
vendor/bin/artisec scan --format=json --output=security.json --fail-on=high
vendor/bin/artisec scan --format=markdown --output=security.md   # for a merge request comment
```

## Rules

<!-- rules:start -->

| Rule                                                                   | What it finds                               | Severity | Confidence | CWE                                                          | OWASP 2025 |
| ---------------------------------------------------------------------- | ------------------------------------------- | -------- | ---------- | ------------------------------------------------------------ | ---------- |
| [`sql-injection`](docs/rules/sql-injection.md)                         | SQL injection in raw queries                | Critical | High       | [CWE-89](https://cwe.mitre.org/data/definitions/89.html)     | A05:2025   |
| [`command-injection`](docs/rules/command-injection.md)                 | OS command injection                        | Critical | High       | [CWE-78](https://cwe.mitre.org/data/definitions/78.html)     | A05:2025   |
| [`code-injection`](docs/rules/code-injection.md)                       | Code injection with eval and friends        | Critical | High       | [CWE-95](https://cwe.mitre.org/data/definitions/95.html)     | A05:2025   |
| [`insecure-deserialization`](docs/rules/insecure-deserialization.md)   | Unserialize of user input                   | Critical | High       | [CWE-502](https://cwe.mitre.org/data/definitions/502.html)   | A08:2025   |
| [`xss-response`](docs/rules/xss-response.md)                           | Reflected XSS in a response                 | High     | High       | [CWE-79](https://cwe.mitre.org/data/definitions/79.html)     | A05:2025   |
| [`blade-unescaped-output`](docs/rules/blade-unescaped-output.md)       | Unescaped Blade output                      | High     | Low        | [CWE-79](https://cwe.mitre.org/data/definitions/79.html)     | A05:2025   |
| [`mass-assignment`](docs/rules/mass-assignment.md)                     | Mass assignment                             | High     | Medium     | [CWE-915](https://cwe.mitre.org/data/definitions/915.html)   | A08:2025   |
| [`path-traversal`](docs/rules/path-traversal.md)                       | Path traversal                              | High     | High       | [CWE-22](https://cwe.mitre.org/data/definitions/22.html)     | A01:2025   |
| [`ssrf`](docs/rules/ssrf.md)                                           | Server side request forgery                 | High     | High       | [CWE-918](https://cwe.mitre.org/data/definitions/918.html)   | A01:2025   |
| [`open-redirect`](docs/rules/open-redirect.md)                         | Open redirect                               | Medium   | High       | [CWE-601](https://cwe.mitre.org/data/definitions/601.html)   | A01:2025   |
| [`upload-missing-validation`](docs/rules/upload-missing-validation.md) | File upload without type or size validation | Medium   | High       | [CWE-434](https://cwe.mitre.org/data/definitions/434.html)   | A06:2025   |
| [`upload-original-filename`](docs/rules/upload-original-filename.md)   | Upload stored under the client file name    | High     | High       | [CWE-73](https://cwe.mitre.org/data/definitions/73.html)     | A06:2025   |
| [`route-missing-auth`](docs/rules/route-missing-auth.md)               | State changing route without authentication | Medium   | Low        | [CWE-306](https://cwe.mitre.org/data/definitions/306.html)   | A07:2025   |
| [`csrf-exception-wildcard`](docs/rules/csrf-exception-wildcard.md)     | CSRF protection skipped with a wildcard     | High     | High       | [CWE-352](https://cwe.mitre.org/data/definitions/352.html)   | A01:2025   |
| [`hardcoded-secret`](docs/rules/hardcoded-secret.md)                   | Hardcoded secret                            | High     | Medium     | [CWE-798](https://cwe.mitre.org/data/definitions/798.html)   | A07:2025   |
| [`app-key-weak`](docs/rules/app-key-weak.md)                           | Missing, weak or shared APP_KEY             | High     | High       | [CWE-321](https://cwe.mitre.org/data/definitions/321.html)   | A04:2025   |
| [`app-debug-enabled`](docs/rules/app-debug-enabled.md)                 | Debug mode in production                    | High     | High       | [CWE-489](https://cwe.mitre.org/data/definitions/489.html)   | A02:2025   |
| [`env-file-committed`](docs/rules/env-file-committed.md)               | .env file committed or exposed              | High     | High       | [CWE-538](https://cwe.mitre.org/data/definitions/538.html)   | A01:2025   |
| [`debug-tools-exposed`](docs/rules/debug-tools-exposed.md)             | Debug tools exposed in production           | High     | High       | [CWE-489](https://cwe.mitre.org/data/definitions/489.html)   | A02:2025   |
| [`weak-password-hashing`](docs/rules/weak-password-hashing.md)         | Weak password hashing                       | High     | High       | [CWE-916](https://cwe.mitre.org/data/definitions/916.html)   | A04:2025   |
| [`insecure-randomness`](docs/rules/insecure-randomness.md)             | Predictable random values for secrets       | Medium   | Medium     | [CWE-338](https://cwe.mitre.org/data/definitions/338.html)   | A04:2025   |
| [`ssl-verification-disabled`](docs/rules/ssl-verification-disabled.md) | TLS certificate verification disabled       | High     | High       | [CWE-295](https://cwe.mitre.org/data/definitions/295.html)   | A07:2025   |
| [`insecure-session-cookie`](docs/rules/insecure-session-cookie.md)     | Insecure session cookie settings            | Medium   | High       | [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html) | A02:2025   |
| [`cors-wildcard-credentials`](docs/rules/cors-wildcard-credentials.md) | CORS allows any origin with credentials     | High     | High       | [CWE-942](https://cwe.mitre.org/data/definitions/942.html)   | A02:2025   |
| [`env-outside-config`](docs/rules/env-outside-config.md)               | env() used outside config files             | Low      | High       | [CWE-636](https://cwe.mitre.org/data/definitions/636.html)   | A10:2025   |
| [`vulnerable-dependency`](docs/rules/vulnerable-dependency.md)         | Dependency with a known vulnerability       | High     | High       | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) | A03:2025   |

<!-- rules:end -->

Each rule page explains the bug, shows vulnerable and fixed code, and says how the scanner decides. They are written to be read on their own, for example in a workshop.

## How it works

The scanner parses every PHP file once and walks the tree once, handing each node to every rule. While it walks, it keeps track of which variables hold request input in the current function and which sinks they were sanitized for. Blade templates, env files, `composer.json`, git state and route tables have their own targeted readers. [docs/how-it-works.md](docs/how-it-works.md) has the details and the known limits.

## Contributing

New rules, false positive reports and fixtures from real world patterns are very welcome. [CONTRIBUTING.md](CONTRIBUTING.md) walks through adding a rule. Run `composer run check` before you push, it runs the same checks as CI.

Found a vulnerability in the scanner itself? Please follow [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).

## Bahasa Indonesia

Artisec adalah pemindai keamanan statis khusus Laravel. Kode dibaca sebagai AST (bukan regex), lalu input dari request ditelusuri sampai ke tempat berbahaya seperti query SQL mentah, perintah shell, redirect, path file, HTML dan model.

Setiap temuan berisi file dan baris, tingkat keparahan (severity), tingkat keyakinan (confidence), saran perbaikan, CWE, kategori OWASP Top 10:2025, dan tautan ke halaman penjelasan berisi contoh kode rentan dan kode yang sudah diperbaiki.

### Cara pakai

Di dalam aplikasi Laravel:

```bash
composer require --dev yourboomax/artisec
vendor/bin/artisec scan
```

Untuk memindai proyek lain tanpa menambahkannya sebagai dependency:

```bash
composer global require yourboomax/artisec
artisec scan /path/ke/aplikasi-laravel
```

### Hal penting

- **Confidence.** Temuan dengan confidence rendah adalah heuristik (misalnya `{!! $var !!}` atau route tanpa middleware auth yang terlihat). Secara default disembunyikan, tampilkan dengan `--min-confidence=low` saat melakukan review.
- **Mengabaikan temuan.** Tambahkan komentar `// security-ignore nama-rule -- alasan` di baris yang sama atau satu baris di atasnya.
- **Baseline.** Untuk proyek lama, jalankan `scan --generate-baseline` sekali, lalu CI hanya gagal jika ada temuan baru.
- **CI.** Gunakan `--format=sarif` dan unggah ke GitHub code scanning, contoh workflow ada di folder [examples/github-actions](examples/github-actions). Exit code `1` berarti ada temuan setara atau di atas `--fail-on` (default `high`).
- **Aman untuk kode yang belum dipercaya.** Scanner tidak pernah menjalankan kode proyek yang dipindai. Konfigurasi berupa JSON, dan `composer audit` dijalankan tanpa plugin dan script.

### Untuk pengajar dan pembelajar

Setiap rule punya halaman di [docs/rules](docs/rules) yang bisa dipakai sebagai materi belajar: penjelasan bug, cara serangannya, kode rentan, kode yang aman, pemetaan CWE dan OWASP, serta referensi. Folder [tests/Fixtures/vulnerable-app](tests/Fixtures/vulnerable-app) berisi aplikasi mini yang sengaja dibuat rentan, dan [tests/Fixtures/safe-app](tests/Fixtures/safe-app) berisi versi amannya. Keduanya cocok untuk latihan code review.

Kontribusi sangat diterima, terutama laporan false positive dan rule baru. Panduannya ada di [CONTRIBUTING.md](CONTRIBUTING.md).
