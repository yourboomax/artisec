<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Rules\Support\Names;
use Yourboomax\SecurityScanner\Severity;

final class WeakPasswordHashingRule extends AbstractPhpRule
{
    private const FAST_HASHES = ['md5', 'sha1', 'crc32', 'hash', 'hash_hmac'];

    private const PASSWORD_NAME = '/(password|passwd|passwort|passphrase|passcode|pwd|^pass|^pin)$/i';

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'weak-password-hashing',
            title: 'Weak password hashing',
            summary: 'A password goes through md5(), sha1() or hash(). These are built to be fast, so a leaked table is cracked in hours with a GPU.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 916,
            cweTitle: 'Use of Password Hash With Insufficient Computational Effort',
            owasp: Owasp::A04,
            fix: 'Hash with Hash::make() (bcrypt or argon2) and verify with Hash::check(). Rehash old md5 or sha1 hashes when users log in next.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Expr\FuncCall) {
            return;
        }

        $name = Code::funcName($node);

        if ($name === null || ! in_array($name, self::FAST_HASHES, true)) {
            return;
        }

        $input = Code::arg($node, in_array($name, ['hash', 'hash_hmac'], true) ? 1 : 0);

        // The Have I Been Pwned range API takes a SHA-1 prefix by design.
        if ($input === null || stripos($context->file->contents(), 'pwnedpasswords') !== false) {
            return;
        }

        foreach (Names::mentionedIn($input) as $mentioned) {
            if (preg_match(self::PASSWORD_NAME, $mentioned)) {
                $context->report(
                    $this,
                    $node,
                    sprintf('%s() is used on %s. A fast hash does not protect a leaked password.', $name, $context->slice($input, 50)),
                );

                return;
            }
        }
    }
}
