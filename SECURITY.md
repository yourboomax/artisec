# Security Policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability in the scanner

Please **do not** open a public issue.

Use GitHub's private vulnerability reporting (the **Security** tab, then **Report a vulnerability**). Include what is affected, steps to reproduce or a proof of concept, and the impact you expect.

You will get a first reply within 72 hours. Once a fix is ready we publish an advisory and credit you, unless you prefer to stay anonymous.

## In scope

The scanner is built to run on code you do not trust yet, for example a project you are about to audit. So these are in scope:

- anything that makes the scanner execute code from the scanned project (the config is JSON for this reason, and `composer audit` runs with `--no-plugins --no-scripts`)
- path traversal or file writes outside the paths you asked for (`--output`, `--generate-baseline`)
- crashes or hangs caused by crafted source files, Blade templates, env files or `composer.lock`
- output that can inject into the system reading it, such as SARIF or Markdown that breaks out of its context

## Out of scope

- false positives and missed vulnerabilities in scanned code: please use the issue forms, they are bugs, not vulnerabilities
- vulnerabilities in the deliberately vulnerable fixture app under `tests/Fixtures/vulnerable-app`

## Found a vulnerability in someone else's app with this scanner?

Report it to that project privately, following its own SECURITY.md or contact, and give them time to fix it before you publish anything. Please do not post findings about third party projects in this repository's issues.
