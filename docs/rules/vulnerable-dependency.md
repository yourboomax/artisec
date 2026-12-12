# Dependency with a known vulnerability

<!-- meta:start -->

| Rule id                 | Severity | Confidence | CWE                                                                                                         | OWASP Top 10:2025                                                                                                |
| ----------------------- | -------- | ---------- | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `vulnerable-dependency` | High     | High       | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) Dependency on Vulnerable Third-Party Component | [A03:2025 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/) |

composer.lock pins a package version with a published security advisory, found by "composer audit".

**Fix in one line:** Update the package to a fixed version (composer update vendor/package --with-dependencies) and run composer audit again.

<!-- meta:end -->

## What it finds

Packages pinned in `composer.lock` that have a published security advisory, as reported by `composer audit`. One finding per package, with the worst severity of its advisories, the CVE or advisory ids and a link to the first advisory. The finding points at the package's entry in `composer.lock`.

## Why it matters

Most Laravel apps run far more third party code than their own. Known vulnerabilities in it come with public exploit details, and scanners on the internet look for them by version. Ignition's CVE-2021-3129 went from advisory to mass exploitation in days.

## Vulnerable code

```json
{
  "name": "guzzlehttp/guzzle",
  "version": "7.4.0"
}
```

## Fixed code

```bash
composer update guzzlehttp/guzzle --with-dependencies
composer audit
```

If the fix needs a new major version of a framework package, plan the upgrade and check the advisory for a workaround in the meantime.

## How the scanner decides

The scanner runs `composer audit --locked --format=json --no-plugins --no-scripts` in the scanned project. `--no-plugins` and `--no-scripts` keep Composer from running code from a project you do not trust yet. This needs `composer` on the PATH and network access to Packagist. When either is missing, the scan prints a note and goes on. Turn the audit off with `--no-audit` or `"composer_audit": false` in the config file.

## Ignoring a finding

Use a baseline (`--generate-baseline`) for advisories you have accepted, or Composer's own `audit.ignore` setting in `composer.json`, which this scanner respects since it asks Composer.

## References

- [Composer docs: audit](https://getcomposer.org/doc/03-cli.md#audit)
- [FriendsOfPHP security advisories database](https://github.com/FriendsOfPHP/security-advisories)
- [GitHub Advisory Database](https://github.com/advisories?query=ecosystem%3Acomposer)
