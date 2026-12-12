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

final class InsecureRandomnessRule extends AbstractPhpRule
{
    /** Predictable sources: seeded PRNGs and the clock. */
    private const WEAK_SOURCES = ['rand', 'mt_rand', 'uniqid', 'lcg_value', 'str_shuffle', 'array_rand', 'shuffle', 'microtime', 'mt_srand', 'srand'];

    /** Words in a name that say the value guards something. */
    private const SECRET_WORDS = [
        'token', 'secret', 'otp', 'nonce', 'salt', 'password', 'passwd', 'pwd', 'pin', 'code', 'coupon', 'voucher',
        'csrf', 'signature', 'recovery', 'apikey', 'activation', 'verification', 'verify', 'invite', 'invitation',
        'reset', 'confirmation', '2fa', 'mfa', 'passcode', 'otc',
    ];

    /** Words in a name that make "code" or "token" harmless. */
    private const HARMLESS_WORDS = [
        'country', 'zip', 'postal', 'post', 'area', 'phone', 'color', 'colour', 'currency', 'status', 'error', 'http',
        'response', 'lang', 'locale', 'product', 'item', 'order', 'invoice', 'sku', 'barcode', 'qr', 'cache', 'file',
        'filename', 'temp', 'tmp', 'seed', 'delay', 'sleep', 'retry', 'jitter', 'sample', 'test', 'demo', 'fake',
        'dummy', 'index', 'position', 'ticket', 'reference', 'ref', 'trace', 'uuid', 'slug', 'name', 'referral',
        'short', 'tracking', 'request', 'job', 'batch', 'color', 'avatar', 'image', 'random',
    ];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'insecure-randomness',
            title: 'Predictable random values for secrets',
            summary: 'A token, OTP, password or reset code comes from rand(), mt_rand(), uniqid() or microtime(). Their output can be predicted or brute forced, so an attacker can guess the secret.',
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            cwe: 338,
            cweTitle: 'Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)',
            owasp: Owasp::A04,
            fix: 'Use Str::random(40) for tokens, random_int(100000, 999999) for numeric codes, or bin2hex(random_bytes(32)). They read from the operating system CSPRNG.',
        );
    }

    /** Functions that turn their input into the value, so weak input means a weak value. */
    private const TRANSFORMS = ['md5', 'sha1', 'hash', 'base64_encode', 'bin2hex', 'dechex', 'base_convert', 'strval', 'str_pad', 'substr', 'implode', 'sprintf', 'strtoupper', 'strtolower', 'crc32', 'uniqid', 'hash_hmac'];

    /**
     * False when the weak value only sizes or seeds something else, as in
     * Str::random(mt_rand(5, 9)), where the output is still strong.
     */
    private function feedsValueDirectly(Node $node): bool
    {
        $current = $node;

        while (($parent = $current->getAttribute('parent')) instanceof Node\Arg) {
            $call = $parent->getAttribute('parent');

            if (! $call instanceof Expr\FuncCall || ! in_array(Code::funcName($call), self::TRANSFORMS, true)) {
                return false;
            }

            $current = $call;
        }

        return true;
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Expr\FuncCall) {
            return;
        }

        $name = Code::funcName($node);

        if ($name === null || ! in_array($name, self::WEAK_SOURCES, true)) {
            return;
        }

        if (! $this->feedsValueDirectly($node)) {
            return;
        }

        $target = Names::storedAs($node);

        if ($target === null) {
            return;
        }

        $words = Names::words($target);
        $isSecret = array_intersect($words, self::SECRET_WORDS) !== [] || (in_array('api', $words, true) && in_array('key', $words, true));

        if (! $isSecret || array_intersect($words, self::HARMLESS_WORDS) !== []) {
            return;
        }

        $context->report(
            $this,
            $node,
            sprintf('%s() produces "%s". Its output is predictable, so the value can be guessed.', $name, $target),
        );
    }
}
