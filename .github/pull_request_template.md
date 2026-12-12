## What and why

<!-- What does this change and why is it needed? Link the issue if there is one. -->

## How to test

<!-- A snippet or fixture line that shows the change, before and after. -->

## Checklist

- [ ] `composer run check` passes (Pint, PHPStan, tests and the self scan, the same checks as CI)
- [ ] New or changed rules have `expect:` markers in `tests/Fixtures/vulnerable-app` and a clean twin in `tests/Fixtures/safe-app`
- [ ] New rules have `docs/rules/<rule-id>.md` and a row in the README rule table
- [ ] No real secrets or code from private applications in fixtures or tests
