<?php

/*
 * Keeps the generated parts of the docs in sync with the rule metadata in
 * the code: the header table of every docs/rules/<id>.md and the rule table
 * in README.md. The hand written text around them is left alone.
 *
 *   php tools/generate-docs.php           rewrite the generated blocks
 *   php tools/generate-docs.php --check   exit 1 when a block is out of date
 */

use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Rules\RuleMeta;
use Yourboomax\SecurityScanner\Rules\RuleRegistry;

require dirname(__DIR__).'/vendor/autoload.php';

$root = dirname(__DIR__);
$check = in_array('--check', $argv, true);
$stale = [];

$metas = array_map(fn ($rule): RuleMeta => $rule->meta(), RuleRegistry::all());

$replaceBlock = function (string $file, string $name, string $content) use ($check, &$stale): void {
    $text = (string) file_get_contents($file);
    $pattern = '/(<!-- '.$name.':start -->).*?(<!-- '.$name.':end -->)/s';

    if (! preg_match($pattern, $text)) {
        $stale[] = $file.' has no "'.$name.'" block';

        return;
    }

    // Blank lines around the content, the way Prettier writes Markdown.
    $updated = (string) preg_replace_callback($pattern, fn (array $match): string => $match[1]."\n\n".rtrim($content)."\n\n".$match[2], $text);

    // Prettier pads Markdown tables, which must not count as a change.
    $normalize = fn (string $markdown): string => (string) preg_replace(['/ {2,}/', '/-{3,}/', '/\n{3,}/'], [' ', '---', "\n\n"], $markdown);

    if ($normalize($updated) === $normalize($text)) {
        return;
    }

    if ($check) {
        $stale[] = $file;

        return;
    }

    file_put_contents($file, $updated);
};

foreach ($metas as $meta) {
    $file = $root.'/docs/rules/'.$meta->id.'.md';

    if (! is_file($file)) {
        $stale[] = $file.' is missing';

        continue;
    }

    $replaceBlock($file, 'meta', implode("\n", [
        '| Rule id | Severity | Confidence | CWE | OWASP Top 10:2025 |',
        '| --- | --- | --- | --- | --- |',
        sprintf(
            '| `%s` | %s | %s | [%s](%s) %s | [%s](%s) |',
            $meta->id,
            ucfirst($meta->severity->value),
            ucfirst($meta->confidence->value),
            $meta->cweId(),
            $meta->cweUrl(),
            $meta->cweTitle,
            $meta->owasp->label(),
            $meta->owasp->url(),
        ),
        '',
        $meta->summary,
        '',
        '**Fix in one line:** '.$meta->fix,
        '',
    ]));
}

$rows = [
    '| Rule | What it finds | Severity | Confidence | CWE | OWASP 2025 |',
    '| --- | --- | --- | --- | --- | --- |',
];

foreach ($metas as $meta) {
    $rows[] = sprintf(
        '| [`%s`](docs/rules/%s.md) | %s | %s | %s | [%s](%s) | %s |',
        $meta->id,
        $meta->id,
        $meta->title,
        ucfirst($meta->severity->value),
        ucfirst($meta->confidence->value),
        $meta->cweId(),
        $meta->cweUrl(),
        $meta->owasp->value,
    );
}

$replaceBlock($root.'/README.md', 'rules', implode("\n", $rows)."\n");

if ($stale !== []) {
    fwrite(STDERR, "Out of date, run \"php tools/generate-docs.php\":\n  ".implode("\n  ", $stale)."\n");
    exit(1);
}

echo $check ? 'Docs are in sync with '.Brand::NAME." rules.\n" : "Docs updated.\n";
