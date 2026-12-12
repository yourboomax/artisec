<?php

namespace Yourboomax\SecurityScanner\Project;

use Yourboomax\SecurityScanner\Config\Config;

/**
 * The Laravel app being scanned: which files count, and cached access to them.
 */
final class Project
{
    public readonly string $root;

    public readonly Git $git;

    /** @var list<SourceFile>|null */
    private ?array $phpFiles = null;

    /** @var list<SourceFile>|null */
    private ?array $bladeFiles = null;

    /** @var array<string, SourceFile> */
    private array $files = [];

    /** @var array<string, string>|null */
    private ?array $psr4 = null;

    /** @var array<string, mixed>|false|null */
    private array|false|null $composerJson = null;

    /** @var array<string, true>|false|null */
    private array|false|null $routeParameters = null;

    public function __construct(string $root, public readonly Config $config = new Config, ?Git $git = null)
    {
        $real = realpath($root);

        if ($real === false || ! is_dir($real)) {
            throw new \InvalidArgumentException(sprintf('"%s" is not a directory.', $root));
        }

        $this->root = $real;
        $this->git = $git ?? new Git($real);
    }

    /**
     * PHP files to scan, Blade templates excluded.
     *
     * @return list<SourceFile>
     */
    public function phpFiles(): array
    {
        if ($this->phpFiles === null) {
            $this->discover();
        }

        return $this->phpFiles ?? [];
    }

    /**
     * @return list<SourceFile>
     */
    public function bladeFiles(): array
    {
        if ($this->bladeFiles === null) {
            $this->discover();
        }

        return $this->bladeFiles ?? [];
    }

    /**
     * Dotenv files in the project root, plus any inside public/ where the web
     * server would hand them out.
     *
     * @return list<EnvFile>
     */
    public function envFiles(): array
    {
        $found = [];

        foreach (['', 'public/'] as $directory) {
            foreach (glob($this->root.'/'.$directory.'.env*', GLOB_NOSORT) ?: [] as $path) {
                $relative = $directory.basename($path);

                if (is_file($path) && ! $this->isExcluded($relative)) {
                    $found[$relative] = EnvFile::parse($relative, (string) file_get_contents($path));
                }
            }
        }

        ksort($found);

        return array_values($found);
    }

    public function exists(string $relativePath): bool
    {
        return is_file($this->root.'/'.$relativePath);
    }

    /**
     * Any file by path, scanned or not. Used to follow references, such as a
     * route to its controller.
     */
    public function file(string $relativePath): ?SourceFile
    {
        $relativePath = ltrim($relativePath, '/');

        if (isset($this->files[$relativePath])) {
            return $this->files[$relativePath];
        }

        if (! $this->exists($relativePath)) {
            return null;
        }

        return $this->files[$relativePath] = new SourceFile($relativePath, $this->root.'/'.$relativePath);
    }

    /**
     * Finds the file of a class through the PSR-4 map in composer.json.
     */
    public function classFile(string $class): ?SourceFile
    {
        $class = ltrim($class, '\\');

        foreach ($this->psr4() as $prefix => $directory) {
            if (str_starts_with($class, $prefix)) {
                $relative = ($directory === '' ? '' : $directory.'/').str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
                $file = $this->file($relative);

                if ($file !== null) {
                    return $file;
                }
            }
        }

        return null;
    }

    /**
     * Names used as {placeholders} in route URIs, plus names Laravel fills
     * by position from resource routes. Null when the project has no route
     * files to read, so callers cannot tell.
     *
     * @return array<string, true>|null
     */
    public function routeParameterNames(): ?array
    {
        if ($this->routeParameters === null) {
            $names = [];
            $found = false;

            foreach ($this->phpFiles() as $file) {
                if (! $file->isUnder('routes')) {
                    continue;
                }

                $found = true;
                preg_match_all('/\{(\w+)\??\}/', $file->contents(), $matches);
                foreach ($matches[1] as $name) {
                    $names[$name] = true;
                    $names[lcfirst(str_replace('_', '', ucwords($name, '_')))] = true;
                }
            }

            $this->routeParameters = $found ? $names + array_fill_keys(['id', 'slug', 'uuid', 'key', 'name', 'token', 'hash', 'code', 'username'], true) : false;
        }

        return $this->routeParameters === false ? null : $this->routeParameters;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function composerJson(): ?array
    {
        if ($this->composerJson === null) {
            $decoded = $this->exists('composer.json') ? json_decode((string) file_get_contents($this->root.'/composer.json'), true) : null;
            $this->composerJson = is_array($decoded) ? $decoded : false;
        }

        return $this->composerJson === false ? null : $this->composerJson;
    }

    public function isExcluded(string $relativePath): bool
    {
        // Dependencies are skipped at any depth, packages/foo/vendor included.
        if (preg_match('#(^|/)(vendor|node_modules)(/|$)#', $relativePath)) {
            return true;
        }

        foreach ([...Config::ALWAYS_EXCLUDED, ...$this->config->exclude] as $pattern) {
            if ($pattern === '') {
                continue;
            }

            if ($relativePath === $pattern || str_starts_with($relativePath, $pattern.'/')) {
                return true;
            }

            if (strpbrk($pattern, '*?[') !== false && (fnmatch($pattern, $relativePath) || fnmatch($pattern.'/*', $relativePath))) {
                return true;
            }
        }

        return false;
    }

    private function isIncluded(string $relativePath): bool
    {
        if ($this->config->paths === []) {
            return true;
        }

        foreach ($this->config->paths as $path) {
            if ($relativePath === $path || str_starts_with($relativePath, $path.'/')) {
                return true;
            }
        }

        return false;
    }

    private function discover(): void
    {
        $php = [];
        $blade = [];

        $directory = new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_FILEINFO);

        // Pruning excluded folders here, instead of filtering afterwards,
        // keeps node_modules and vendor from being walked at all.
        $filter = new \RecursiveCallbackFilterIterator($directory, function (\SplFileInfo $file): bool {
            $relative = substr($file->getPathname(), strlen($this->root) + 1);

            if ($file->isDir()) {
                return ! $file->isLink() && ! $this->isExcluded($relative);
            }

            return str_ends_with($relative, '.php') && ! $this->isExcluded($relative) && $this->isIncluded($relative);
        });

        foreach (new \RecursiveIteratorIterator($filter, \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD) as $file) {
            /** @var \SplFileInfo $file */
            $relative = str_replace('\\', '/', substr($file->getPathname(), strlen($this->root) + 1));
            $source = $this->files[$relative] ??= new SourceFile($relative, $file->getPathname());

            if ($source->isBlade()) {
                $blade[$relative] = $source;
            } else {
                $php[$relative] = $source;
            }
        }

        ksort($php);
        ksort($blade);

        $this->phpFiles = array_values($php);
        $this->bladeFiles = array_values($blade);
    }

    /**
     * @return array<string, string> namespace prefix => directory
     */
    private function psr4(): array
    {
        if ($this->psr4 !== null) {
            return $this->psr4;
        }

        $map = [];
        $autoload = $this->composerJson()['autoload']['psr-4'] ?? [];

        if (is_array($autoload)) {
            foreach ($autoload as $prefix => $directories) {
                foreach ((array) $directories as $directory) {
                    $map[(string) $prefix] = trim((string) $directory, '/');
                }
            }
        }

        // A Laravel app without composer.json still keeps App\ in app/.
        $map += ['App\\' => 'app'];

        return $this->psr4 = $map;
    }
}
