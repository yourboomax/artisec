<?php

namespace Yourboomax\SecurityScanner\Project;

use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\NodeVisitor\ParentConnectingVisitor;
use PhpParser\Parser;
use PhpParser\ParserFactory;

final class SourceFile
{
    private static ?Parser $parser = null;

    private ?string $contents = null;

    /** @var list<string>|null */
    private ?array $lines = null;

    /** @var array<Node\Stmt>|null */
    private ?array $ast = null;

    private bool $parsed = false;

    private ?string $parseError = null;

    public function __construct(
        public readonly string $relativePath,
        public readonly string $absolutePath,
        ?string $contents = null,
    ) {
        $this->contents = $contents;
    }

    public static function fromString(string $relativePath, string $contents): self
    {
        return new self($relativePath, $relativePath, $contents);
    }

    public function contents(): string
    {
        if ($this->contents === null) {
            $read = @file_get_contents($this->absolutePath);
            $this->contents = $read === false ? '' : $read;
        }

        return $this->contents;
    }

    /**
     * @return list<string>
     */
    public function lines(): array
    {
        return $this->lines ??= preg_split('/\r\n|\r|\n/', $this->contents()) ?: [];
    }

    public function line(int $number): string
    {
        return $this->lines()[$number - 1] ?? '';
    }

    public function lineAt(int $offset): int
    {
        return substr_count($this->contents(), "\n", 0, max(0, min($offset, strlen($this->contents())))) + 1;
    }

    public function isBlade(): bool
    {
        return str_ends_with($this->relativePath, '.blade.php');
    }

    public function isUnder(string $directory): bool
    {
        return str_starts_with($this->relativePath, rtrim($directory, '/').'/');
    }

    public function basename(): string
    {
        return basename($this->relativePath);
    }

    /**
     * The exact source text of a node, for messages that quote the code.
     */
    public function slice(Node $node, int $max = 80): string
    {
        $start = $node->getStartFilePos();
        $end = $node->getEndFilePos();

        if ($start < 0 || $end < $start) {
            return '';
        }

        $text = preg_replace('/\s+/', ' ', substr($this->contents(), $start, $end - $start + 1)) ?? '';

        return mb_strlen($text) > $max ? mb_substr($text, 0, $max - 3).'...' : $text;
    }

    /**
     * Parsed with names resolved and parent links set, or null when the file
     * does not parse. Cached until release() so rules can share one tree.
     *
     * @return array<Node\Stmt>|null
     */
    public function ast(): ?array
    {
        if ($this->parsed) {
            return $this->ast;
        }

        $this->parsed = true;

        try {
            $ast = self::parser()->parse($this->contents()) ?? [];
        } catch (Error $error) {
            $this->parseError = $error->getMessage();

            return null;
        }

        $traverser = new NodeTraverser;
        $traverser->addVisitor(new NameResolver(null, ['preserveOriginalNames' => true]));
        $traverser->addVisitor(new ParentConnectingVisitor);

        /** @var array<Node\Stmt> $resolved */
        $resolved = $traverser->traverse($ast);

        return $this->ast = $resolved;
    }

    public function parseError(): ?string
    {
        return $this->parseError;
    }

    /**
     * Frees the syntax tree. Trees are large, and a full scan of a big app
     * would otherwise keep every one of them in memory at once.
     */
    public function release(): void
    {
        $this->ast = null;
        $this->parsed = false;
        $this->lines = null;
    }

    public static function parser(): Parser
    {
        return self::$parser ??= (new ParserFactory)->createForNewestSupportedVersion();
    }
}
