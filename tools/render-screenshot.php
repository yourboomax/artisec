<?php

/*
 * Renders the console report of a scan of the vulnerable fixture app as an
 * SVG "terminal screenshot" for the README, so the image always matches the
 * real output.
 *
 *   php tools/render-screenshot.php > docs/images/console.svg
 */

$root = dirname(__DIR__);
$fixture = $root.'/tests/Fixtures/vulnerable-app';

$command = [
    PHP_BINARY, $root.'/bin/laravel-security-scanner', 'scan', $fixture, '--ansi', '--no-audit', '--fail-on=none',
    '--rule=command-injection', '--rule=ssrf', '--rule=insecure-deserialization',
];

$process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$ansi = stream_get_contents($pipes[1]);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($process);

// Test markers and the local folder layout do not belong in the image.
$ansi = (string) preg_replace('# *// exp[a-z0-9:, -]*(\.\.\.)?#', '', (string) $ansi);
$ansi = str_replace($fixture, '~/code/shop', (string) $ansi);
$ansi = (string) preg_replace('/\(\d+\.\ds\)/', '(0.1s)', $ansi);

$palette = [
    30 => '#11111b', 31 => '#f38ba8', 32 => '#a6e3a1', 33 => '#f9e2af', 34 => '#89b4fa', 35 => '#cba6f7', 36 => '#94e2d5', 37 => '#cdd6f4',
    90 => '#7f849c', 91 => '#f38ba8', 92 => '#a6e3a1', 93 => '#f9e2af', 94 => '#89b4fa', 95 => '#cba6f7', 96 => '#94e2d5', 97 => '#ffffff',
];
// Badge backgrounds need more contrast than text colors.
$backgroundPalette = [40 => '#11111b', 41 => '#d20f39', 42 => '#40a02b', 43 => '#df8e1d', 44 => '#1e66f5', 45 => '#8839ef', 46 => '#179299', 47 => '#bcc0cc'];
$background = '#1e1e2e';
$foreground = '#cdd6f4';

$lineHeight = 19;
$charWidth = 8.4;
$padding = 20;
$titleBar = 34;

$lines = explode("\n", rtrim($ansi, "\n"));
$svgLines = [];
$maxColumns = 0;

foreach ($lines as $index => $line) {
    $fg = null;
    $bg = null;
    $bold = false;
    $underline = false;
    $column = 0;
    $spans = [];
    $backgrounds = [];
    $y = $titleBar + $padding + ($index + 1) * $lineHeight - 5;

    foreach (preg_split('/(\e\[[0-9;]*m)/', $line, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY) ?: [] as $part) {
        if (preg_match('/^\e\[([0-9;]*)m$/', $part, $match)) {
            foreach (explode(';', $match[1] === '' ? '0' : $match[1]) as $code) {
                $code = (int) $code;
                match (true) {
                    $code === 0 => [$fg, $bg, $bold, $underline] = [null, null, false, false],
                    $code === 1 => $bold = true,
                    $code === 4 => $underline = true,
                    $code === 22 => $bold = false,
                    $code === 24 => $underline = false,
                    $code === 39 => $fg = null,
                    $code === 49 => $bg = null,
                    ($code >= 30 && $code <= 37) || ($code >= 90 && $code <= 97) => $fg = $palette[$code],
                    $code >= 40 && $code <= 47 => $bg = $backgroundPalette[$code],
                    default => null,
                };
            }

            continue;
        }

        $length = mb_strlen($part);

        if ($bg !== null) {
            $backgrounds[] = sprintf(
                '<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s"/>',
                $padding + $column * $charWidth,
                $y - $lineHeight + 5,
                $length * $charWidth,
                $lineHeight - 1,
                $bg,
            );
        }

        $style = [];
        if ($fg !== null || $bg !== null) {
            $style[] = 'fill="'.($fg ?? ($bg !== null ? $background : $foreground)).'"';
        }
        if ($bold) {
            $style[] = 'font-weight="bold"';
        }
        if ($underline) {
            $style[] = 'text-decoration="underline"';
        }

        $spans[] = sprintf('<tspan x="%.1f" %s>%s</tspan>', $padding + $column * $charWidth, implode(' ', $style), htmlspecialchars($part, ENT_XML1));
        $column += $length;
    }

    $maxColumns = max($maxColumns, $column);
    $svgLines[] = implode('', $backgrounds).sprintf('<text y="%d" xml:space="preserve">%s</text>', $y, implode('', $spans));
}

$width = (int) ceil($padding * 2 + $maxColumns * $charWidth);
$height = $titleBar + $padding * 2 + (count($lines) + 1) * $lineHeight;

echo <<<SVG
<svg xmlns="http://www.w3.org/2000/svg" width="{$width}" height="{$height}" viewBox="0 0 {$width} {$height}" role="img" aria-label="Console output of a scan">
<rect width="100%" height="100%" rx="10" fill="{$background}"/>
<circle cx="22" cy="17" r="6" fill="#f38ba8"/><circle cx="42" cy="17" r="6" fill="#f9e2af"/><circle cx="62" cy="17" r="6" fill="#a6e3a1"/>
<text x="50%" y="22" text-anchor="middle" fill="#7f849c" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13">vendor/bin/laravel-security-scanner scan</text>
<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace" font-size="14" fill="{$foreground}">

SVG;
echo implode("\n", $svgLines);
echo "\n</g>\n</svg>\n";
