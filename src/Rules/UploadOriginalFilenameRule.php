<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\TaintKind;
use Yourboomax\SecurityScanner\Severity;

final class UploadOriginalFilenameRule extends AbstractPhpRule
{
    /** Methods that store an upload, with the position of the file name argument. */
    private const STORE_METHODS = ['storeas' => 1, 'storepubliclyas' => 1, 'move' => 1, 'putfileas' => 2];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'upload-original-filename',
            title: 'Upload stored under the client file name',
            summary: 'An upload is saved with the name or extension the client sent (getClientOriginalName(), getClientOriginalExtension()). In a public folder a file called shell.php becomes code the web server runs.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 73,
            cweTitle: 'External Control of File Name or Path',
            owasp: Owasp::A06,
            fix: 'Let Laravel pick the name with $file->store("avatars") or use $file->hashName(), and take the extension from $file->extension(), which comes from the file content. Keep uploads on a private disk and serve them through a controller.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Expr\MethodCall) {
            return;
        }

        $method = Code::methodName($node);

        if ($method === null || ! isset(self::STORE_METHODS[$method])) {
            return;
        }

        $name = Code::arg($node, self::STORE_METHODS[$method], 'name');
        $taint = $name !== null ? $context->taintOf($name) : null;

        if ($taint === null || $taint->kind !== TaintKind::ClientFileName) {
            return;
        }

        if ($this->isPublic($node, $method, $context)) {
            $context->report(
                $this,
                $node,
                sprintf('%s() saves the upload in a public folder under %s. A file named shell.php would be run by the web server.', Code::methodLabel($node), $taint->describe()),
            );

            return;
        }

        $context->report(
            $this,
            $node,
            sprintf('%s() saves the upload under %s. Users can overwrite each other\'s files and choose any extension.', Code::methodLabel($node), $taint->describe()),
            severity: Severity::Low,
            confidence: Confidence::Medium,
        );
    }

    private function isPublic(Expr\MethodCall $call, string $method, PhpContext $context): bool
    {
        if ($method === 'storepubliclyas') {
            return true;
        }

        if ($method === 'move') {
            $directory = Code::arg($call, 0);

            if ($directory === null) {
                return false;
            }

            $leading = $directory;
            while ($leading instanceof Expr\BinaryOp\Concat) {
                $leading = $leading->left;
            }

            if ($leading instanceof Expr\FuncCall) {
                return Code::funcName($leading) === 'public_path';
            }

            // A relative path is resolved from public/, the web root, when
            // the code runs in a web request.
            $text = Code::stringValue($leading);

            return $text !== null && ! str_starts_with($text, '/') && ! str_contains($text, 'storage');
        }

        $disk = $method === 'putfileas' ? null : Code::arg($call, 2, 'options');

        if ($disk !== null && (Code::stringValue($disk) === 'public'
            || ($disk instanceof Expr\Array_ && Code::stringValue(Code::arrayValue($disk, 'disk')) === 'public'))) {
            return true;
        }

        $path = Code::stringValue(Code::arg($call, 0));
        if ($path !== null && str_starts_with(ltrim($path, '/'), 'public/')) {
            return true;
        }

        // Storage::disk('public')->putFileAs(...)
        $receiver = $call->var;

        return $receiver instanceof Expr\StaticCall && Code::methodName($receiver) === 'disk'
            && $context->isFacade($receiver->class, 'Storage') && Code::stringValue(Code::arg($receiver, 0)) === 'public';
    }
}
