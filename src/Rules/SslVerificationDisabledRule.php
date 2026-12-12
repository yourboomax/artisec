<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Severity;

final class SslVerificationDisabledRule extends AbstractPhpRule
{
    /** Option keys that switch certificate checks off when false (or on when true). */
    private const OFF_WHEN_FALSE = ['verify_peer', 'verify_peer_name', 'CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST', 'CURLOPT_PROXY_SSL_VERIFYPEER'];

    private const OFF_WHEN_TRUE = ['allow_self_signed'];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'ssl-verification-disabled',
            title: 'TLS certificate verification disabled',
            summary: 'An HTTP client, curl handle or stream context accepts any certificate, so anyone on the network path can read and change the traffic, API keys included.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 295,
            cweTitle: 'Improper Certificate Validation',
            owasp: Owasp::A07,
            fix: 'Remove the option. If the server uses a private CA, point verify at that CA bundle ("verify" => storage_path("certs/ca.pem")) instead of turning checks off.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if ($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall) {
            if (Code::methodName($node) === 'withoutverifying') {
                $context->report($this, $node, 'withoutVerifying() makes this HTTP client accept any certificate.');
            }

            return;
        }

        if ($node instanceof Expr\FuncCall && Code::funcName($node) === 'curl_setopt') {
            $option = Code::arg($node, 1);
            $value = Code::arg($node, 2);
            $name = $option instanceof Expr\ConstFetch ? $option->name->toString() : null;

            if ($name !== null && in_array($name, self::OFF_WHEN_FALSE, true) && Code::isFalse($value)) {
                $context->report($this, $node, sprintf('curl_setopt(%s, false) turns certificate checks off for this handle.', $name));
            }

            return;
        }

        if (! $node instanceof Node\ArrayItem || $node->key === null) {
            return;
        }

        $key = Code::arrayKey($node);

        if ($key === null) {
            return;
        }

        if ((in_array($key, self::OFF_WHEN_FALSE, true) && Code::isFalse($node->value))
            || (in_array($key, self::OFF_WHEN_TRUE, true) && Code::isTrue($node->value))) {
            $context->report($this, $node, sprintf('"%s" => %s turns certificate checks off.', $key, Code::isTrue($node->value) ? 'true' : 'false'));

            return;
        }

        // Guzzle's "verify" option. Other arrays use the same key for
        // unrelated things, so outside an HTTP call it is a weaker signal.
        if ($key === 'verify' && Code::isFalse($node->value)) {
            $context->report(
                $this,
                $node,
                '"verify" => false makes the HTTP client accept any certificate.',
                confidence: $this->inHttpClientCall($node) ? Confidence::High : Confidence::Medium,
            );
        }
    }

    private function inHttpClientCall(Node $item): bool
    {
        $call = Code::closest($item, Expr\MethodCall::class, Expr\StaticCall::class, Expr\New_::class, Expr\FuncCall::class);

        if ($call instanceof Expr\New_) {
            return Code::shortClassName($call->class) === 'Client';
        }

        if ($call instanceof Expr\MethodCall || $call instanceof Expr\StaticCall) {
            return in_array(Code::methodName($call), ['withoptions', 'request', 'get', 'post', 'put', 'patch', 'delete', 'send', 'requestasync'], true);
        }

        return false;
    }
}
