<?php

/*
 * Points git at the committed hooks in .githooks, so every clone runs the same
 * pre-push check as CI. Composer calls this after "composer install", which
 * also happens on servers, in CI and in release archives without .git, so it
 * stays quiet there and never fails the install.
 */

chdir(dirname(__DIR__));

// CI never pushes, and a release archive or a copy without git has nothing to
// configure.
if (getenv('CI') || ! file_exists('.git')) {
    return;
}

exec('git --version 2>&1', $output, $status);
if ($status !== 0) {
    return;
}

$current = trim((string) shell_exec('git config --get core.hooksPath'));

if ($current === '.githooks') {
    return;
}

// Someone already chose a hooks directory (Husky, a global hooks setup). Taking
// it over would silently switch their hooks off, so only explain.
if ($current !== '') {
    fwrite(STDERR, "core.hooksPath is set to {$current}, so the pre-push check in .githooks is off.\n");
    fwrite(STDERR, "Run \"git config core.hooksPath .githooks\" to use it.\n");

    return;
}

exec('git config core.hooksPath .githooks 2>&1', $error, $status);

echo $status === 0
    ? "Git hooks enabled: every push runs \"composer run check\" first.\n"
    : 'Could not enable the git hooks in .githooks: '.implode("\n", $error)."\n";
