# .env file committed or exposed

<!-- meta:start -->

| Rule id              | Severity | Confidence | CWE                                                                                                                                        | OWASP Top 10:2025                                                                              |
| -------------------- | -------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| `env-file-committed` | High     | High       | [CWE-538](https://cwe.mitre.org/data/definitions/538.html) Insertion of Sensitive Information into Externally-Accessible File or Directory | [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) |

A real .env file is tracked by git, not ignored, or sits inside public/. Database passwords, APP_KEY and API keys then leak through the repository or straight from the web server.

**Fix in one line:** Run "git rm --cached .env", add .env to .gitignore and rotate every secret that was in it, since git history keeps the old copy. Never place env files inside public/.

<!-- meta:end -->

## What it finds

- any env file inside `public/` (critical, the web server hands it out)
- a real env file tracked by git: `.env`, `.env.production`, `.env.staging`, or backups such as `.env.bak` and `.env.old` (high when it holds secrets)
- other committed env files that hold real looking secrets
- a `.env` that git does not ignore yet, so the next `git add .` commits it

Templates (`.env.example`) and development files (`.env.testing`, `.env.docker`) are not reported here. Real secrets inside them are reported by [hardcoded-secret](hardcoded-secret.md).

## Why it matters

`.env` holds the database password, `APP_KEY`, mail credentials and API keys. Once committed it stays in git history, in every clone and in every fork, even after it is deleted. A `.env` under `public/` is one request away: `https://your-app.test/.env`.

## Vulnerable code

```text
$ git ls-files
.env
app/
...
```

## Fixed code

```bash
git rm --cached .env
echo ".env" >> .gitignore
git commit -m "Stop tracking .env"
# then rotate every secret that was in the file
```

## How the scanner decides

The scanner asks git (`git ls-files`, `git check-ignore`) in the scanned project, so these checks need the project to be a git repository with git on the PATH. Without git they are skipped silently.

## Ignoring a finding

```ini
# security-ignore env-file-committed -- values are fake, used by the docs site build
```

Put the comment on the first line of the env file.

## References

- [Laravel docs: environment file security](https://laravel.com/docs/configuration#environment-file-security)
- [GitHub docs: removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
