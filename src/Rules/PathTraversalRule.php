<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Php\Taint\TaintKind;
use Yourboomax\SecurityScanner\Severity;

final class PathTraversalRule extends AbstractPhpRule
{
    /** Storage and File facade methods, with the positions of their path arguments. */
    private const STORAGE_METHODS = [
        'get' => [0], 'put' => [0], 'download' => [0], 'delete' => [0], 'readstream' => [0], 'writestream' => [0],
        'append' => [0], 'prepend' => [0], 'copy' => [0, 1], 'move' => [0, 1], 'path' => [0], 'response' => [0],
        'getvisibility' => [0], 'setvisibility' => [0], 'deletedirectory' => [0], 'json' => [0], 'lines' => [0],
        'sharedget' => [0], 'getrequire' => [0], 'requireonce' => [0], 'files' => [0], 'allfiles' => [0],
        'directories' => [0], 'putfileas' => [0], 'putfile' => [0],
    ];

    private const RESPONSE_METHODS = ['download' => 0, 'file' => 0];

    private const FUNCTIONS = ['readfile' => 0, 'unlink' => 0, 'file_put_contents' => 0, 'file' => 0, 'rmdir' => 0, 'rename' => 0, 'parse_ini_file' => 0, 'highlight_file' => 0, 'show_source' => 0];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'path-traversal',
            title: 'Path traversal',
            summary: 'A file path built from user input reaches Storage, File, response()->download(), include or a file function, so "../" sequences can read, overwrite or delete files outside the intended folder.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 22,
            cweTitle: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
            owasp: Owasp::A01,
            fix: 'Look the file up by an id from the database instead of a path from the request. If a name is unavoidable, use basename() and check the result against the files you expect.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if ($node instanceof Expr\Include_) {
            $taint = $context->taintOf($node->expr, Sink::Path);

            if ($taint !== null && $taint->kind !== TaintKind::UploadedFile) {
                $context->report(
                    $this,
                    $node,
                    sprintf('%s decides which file is included and executed as PHP.', ucfirst($taint->describe())),
                    severity: Severity::Critical,
                    confidence: $taint->confidence(),
                );
            }

            return;
        }

        foreach ($this->paths($node, $context) as [$label, $path]) {
            $taint = $context->taintOf($path, Sink::Path);

            // Symfony strips folders from client file names, and an
            // UploadedFile points to PHP's temp file, so neither can traverse.
            if ($taint === null || $taint->kind === TaintKind::UploadedFile || $taint->kind === TaintKind::ClientFileName) {
                continue;
            }

            $context->report(
                $this,
                $node,
                sprintf('%s builds the path given to %s. "../" in it reaches files outside the intended folder.', ucfirst($taint->describe()), $label),
                confidence: $taint->confidence(),
            );

            return;
        }
    }

    /**
     * @return list<array{string, Expr}>
     */
    private function paths(Node $node, PhpContext $context): array
    {
        if ($node instanceof Expr\FuncCall) {
            $name = Code::funcName($node);
            $path = $name !== null && isset(self::FUNCTIONS[$name]) ? Code::arg($node, self::FUNCTIONS[$name]) : null;

            return $path !== null ? [[$name.'()', $path]] : [];
        }

        if (! $node instanceof Expr\StaticCall && ! $node instanceof Expr\MethodCall) {
            return [];
        }

        $method = Code::methodName($node);

        if ($method === null) {
            return [];
        }

        $root = $node instanceof Expr\StaticCall ? $node : Code::chainRoot($node);
        $label = null;
        $positions = [];

        if ($root instanceof Expr\StaticCall && ($context->isFacade($root->class, 'Storage') || $context->isFacade($root->class, 'File'))
            && isset(self::STORAGE_METHODS[$method])) {
            $label = Code::shortClassName($root->class).'::'.Code::methodLabel($node).'()';
            $positions = self::STORAGE_METHODS[$method];
        } elseif (isset(self::RESPONSE_METHODS[$method]) && (
            ($root instanceof Expr\FuncCall && Code::funcName($root) === 'response' && $node instanceof Expr\MethodCall)
            || ($root instanceof Expr\StaticCall && $context->isFacade($root->class, 'Response'))
        )) {
            $label = 'response()->'.$method.'()';
            $positions = [self::RESPONSE_METHODS[$method]];
        }

        $paths = [];
        foreach ($positions as $position) {
            $path = Code::arg($node, $position);
            if ($label !== null && $path !== null) {
                $paths[] = [$label, $path];
            }
        }

        return $paths;
    }
}
