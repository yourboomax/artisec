# Unescaped Blade output

<!-- meta:start -->

| Rule id                  | Severity | Confidence | CWE                                                                                                                                           | OWASP Top 10:2025                                                      |
| ------------------------ | -------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `blade-unescaped-output` | High     | Low        | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/) |

{!! !!} prints a value without HTML escaping. If the value holds user data, the browser runs any script in it (stored or reflected XSS).

**Fix in one line:** Use {{ }} which escapes. For user written rich text, clean it with an HTML sanitizer (for example mews/purifier) before printing it with {!! !!}. For data in a script tag use @json or Js::from().

<!-- meta:end -->

## What it finds

Every `{!! !!}` in a Blade template, ranked by what is inside:

- **High confidence, high severity:** the expression reads the request directly, for example `{!! request('q') !!}` or `{!! old('name') !!}`.
- **Low confidence:** `{!! json_encode($data) !!}` without `JSON_HEX_TAG`, which can break out of a `<script>` block.
- **Low confidence, medium severity:** any other variable or method call. Whether it is a bug depends on where the value comes from, which a template cannot tell.

Framework output is skipped: `csrf_field()`, `method_field()`, `$slot`, `$attributes`, pagination `links()`, `Js::from()`, `e()` and `nl2br(e(...))`, translation strings without replacements, and sanitizers such as `clean()` from mews/purifier.

## Why it matters

`{{ }}` runs the value through `htmlspecialchars()`. `{!! !!}` prints it as it is. If a user can write any part of it (a comment, a profile bio, a product description edited by a shop owner), they can store a script that runs for every visitor, admins included.

## Vulnerable code

```blade
<h1>Results for {!! request('q') !!}</h1>
<div class="bio">{!! $user->bio !!}</div>
<script>window.items = {!! json_encode($items) !!};</script>
```

## Fixed code

```blade
<h1>Results for {{ request('q') }}</h1>
<div class="bio">{!! clean($user->bio) !!}</div> {{-- mews/purifier keeps safe HTML only --}}
<script>window.items = @json($items);</script>
```

## How the scanner decides

The expression inside `{!! !!}` is parsed with the same PHP parser as the rest of the code, so `{!! $a ?? request('b') !!}` is understood. Blade comments are ignored. Because only direct request reads are high confidence, most findings of this rule are hidden by default. Run `--min-confidence=low` during a review to list every unescaped output.

## Ignoring a finding

```blade
{{-- security-ignore blade-unescaped-output -- body is Markdown rendered by CommonMark with html_input=escape --}}
{!! $post->html !!}
```

## References

- [Laravel docs: displaying unescaped data](https://laravel.com/docs/blade#displaying-unescaped-data)
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [mews/purifier](https://github.com/mewebstudio/Purifier)
