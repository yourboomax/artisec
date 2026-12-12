<?php

namespace Yourboomax\SecurityScanner\Php;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Php\Taint\Taint;
use Yourboomax\SecurityScanner\Php\Taint\TaintTracker;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Rules\Rule;
use Yourboomax\SecurityScanner\Severity;

/**
 * What a PHP rule knows while it looks at one node: the file, the class and
 * function around the node, and which variables hold user input right now.
 */
final class PhpContext
{
    public readonly TaintTracker $taint;

    public ?string $namespace = null;

    /** @var list<ClassInfo> */
    private array $classes = [];

    /** @var list<Node\FunctionLike> */
    private array $functions = [];

    public function __construct(
        public readonly SourceFile $file,
        public readonly ?Project $project,
        private readonly FindingCollector $findings,
    ) {
        $this->taint = new TaintTracker($this);
    }

    public function report(
        Rule $rule,
        Node $node,
        string $message,
        ?Severity $severity = null,
        ?Confidence $confidence = null,
        ?string $fix = null,
    ): void {
        $this->findings->report($rule, $this->file->relativePath, self::lineOf($node), $message, $severity, $confidence, $fix);
    }

    /**
     * The line of the method name for calls, so each call in a multi line
     * chain gets its own line instead of the line the chain starts on.
     */
    public static function lineOf(Node $node): int
    {
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall || $node instanceof Expr\StaticCall)
            && $node->name instanceof Node\Identifier) {
            return $node->name->getStartLine();
        }

        return $node->getStartLine();
    }

    /**
     * Taint of an expression, or null when it carries no user input or was
     * sanitized for the given sink.
     */
    public function taintOf(Expr $expr, ?Sink $sink = null): ?Taint
    {
        $taint = $this->taint->of($expr);

        return $taint !== null && $sink !== null && $taint->isSanitizedFor($sink) ? null : $taint;
    }

    public function isRequestObject(Expr $expr): bool
    {
        return $this->taint->isRequestObject($expr);
    }

    /**
     * True when a class reference means the Laravel facade or global alias
     * with that short name, and not an app class that happens to share it.
     */
    public function isFacade(Node $class, string $facade): bool
    {
        $resolved = Code::className($class);

        if ($resolved === null || strcasecmp((string) Code::shortClassName($class), $facade) !== 0) {
            return false;
        }

        if (strcasecmp($resolved, $facade) === 0 || str_starts_with($resolved, 'Illuminate\\')) {
            return true;
        }

        $written = Code::writtenClassName($class);

        // Not imported: PHP would look in the current namespace, but Laravel's
        // global alias is what actually answers at runtime.
        return $written !== null && ! str_contains($written, '\\')
            && $this->namespace !== null && $resolved === $this->namespace.'\\'.$written;
    }

    public function slice(Node $node, int $max = 80): string
    {
        return $this->file->slice($node, $max);
    }

    public function class(): ?ClassInfo
    {
        return $this->classes === [] ? null : $this->classes[array_key_last($this->classes)];
    }

    public function function(): ?Node\FunctionLike
    {
        return $this->functions === [] ? null : $this->functions[array_key_last($this->functions)];
    }

    /**
     * HTTP route files. channels.php and console.php hold broadcast and
     * artisan closures, whose arguments do not come from a URL.
     */
    public function isRoutesFile(): bool
    {
        return $this->file->isUnder('routes') && ! in_array($this->file->basename(), ['channels.php', 'console.php'], true);
    }

    public function isConfigFile(): bool
    {
        return $this->file->isUnder('config');
    }

    /**
     * Seeders, factories and migrations run from the console with data the
     * developer wrote, so request centric rules stay quiet there.
     */
    public function isDatabaseScript(): bool
    {
        return $this->file->isUnder('database');
    }

    /**
     * Code only a developer or operator runs: artisan commands, migrations,
     * seeders and scripts in the project root. Their input is trusted, so
     * guesses about unknown variables are skipped there.
     */
    public function isOperatorCode(): bool
    {
        return $this->isDatabaseScript() || $this->file->isUnder('app/Console') || ! str_contains($this->file->relativePath, '/');
    }

    /**
     * @internal Called by the traversal.
     */
    public function enterClass(ClassInfo $class): void
    {
        $this->classes[] = $class;
    }

    /**
     * @internal Called by the traversal.
     */
    public function leaveClass(): void
    {
        array_pop($this->classes);
    }

    /**
     * @internal Called by the traversal.
     */
    public function enterFunction(Node\FunctionLike $function): void
    {
        $this->taint->enterFunction($function);
        $this->functions[] = $function;
    }

    /**
     * @internal Called by the traversal.
     */
    public function leaveFunction(): void
    {
        array_pop($this->functions);
        $this->taint->leaveFunction();
    }
}
