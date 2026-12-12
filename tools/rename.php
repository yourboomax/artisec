<?php

/*
 * Renames the project everywhere: the binary in bin/, the Composer package
 * name, Brand::NAME and DISPLAY_NAME, and every mention in docs, workflows
 * and examples. The PHP namespace stays, it does not contain the name.
 *
 *   php tools/rename.php new-name "New Display Name"
 *
 * Run "composer dump-autoload" and "composer run check" afterwards.
 */

use Yourboomax\SecurityScanner\Brand;

require dirname(__DIR__).'/vendor/autoload.php';

$name = $argv[1] ?? '';
$display = $argv[2] ?? ucwords(str_replace('-', ' ', $name));

if (! preg_match('/^[a-z0-9]+(-[a-z0-9]+)*$/', $name)) {
    fwrite(STDERR, "Usage: php tools/rename.php new-name [\"New Display Name\"]\nThe name must be lowercase kebab case.\n");
    exit(2);
}

$root = dirname(__DIR__);
$old = Brand::NAME;
$oldDisplay = Brand::DISPLAY_NAME;

if ($name === $old) {
    fwrite(STDERR, "The project is already called {$name}.\n");
    exit(2);
}

$changed = 0;
$files = new RecursiveIteratorIterator(new RecursiveCallbackFilterIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
    fn (SplFileInfo $file): bool => ! in_array($file->getFilename(), ['.git', 'vendor', 'node_modules', '.phpunit.cache'], true),
));

foreach ($files as $file) {
    /** @var SplFileInfo $file */
    if (! preg_match('/\.(php|md|json|yml|yaml|neon|xml|svg)$|^(LICENSE|laravel-security-scanner|pre-push)$/', $file->getFilename())) {
        continue;
    }

    $contents = (string) file_get_contents($file->getPathname());
    $updated = str_replace([$old, $oldDisplay], [$name, $display], $contents);

    if ($updated !== $contents) {
        file_put_contents($file->getPathname(), $updated);
        $changed++;
    }
}

rename($root.'/bin/'.$old, $root.'/bin/'.$name);

echo "Renamed {$old} to {$name} in {$changed} files and bin/{$name}.\n";
echo "Next: composer dump-autoload && composer run check\n";
