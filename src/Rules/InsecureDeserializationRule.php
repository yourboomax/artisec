<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Php\Taint\Sink;
use Yourboomax\SecurityScanner\Severity;

final class InsecureDeserializationRule extends AbstractPhpRule
{
    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'insecure-deserialization',
            title: 'Unserialize of user input',
            summary: 'unserialize() on user input lets an attacker create objects of any loaded class. With the gadget chains known for Laravel and its dependencies that is remote code execution.',
            severity: Severity::Critical,
            confidence: Confidence::High,
            cwe: 502,
            cweTitle: 'Deserialization of Untrusted Data',
            owasp: Owasp::A08,
            fix: 'Use json_decode() for data that crosses a trust boundary. If you must unserialize, pass ["allowed_classes" => false].',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if (! $node instanceof Expr\FuncCall) {
            return;
        }

        $name = Code::funcName($node);
        $payload = Code::arg($node, 0);

        if ($payload === null) {
            return;
        }

        if ($name === 'unserialize' || $name === 'igbinary_unserialize') {
            $taint = $context->taintOf($payload, Sink::Deserialization);

            if ($taint === null) {
                return;
            }

            $options = Code::arg($node, 1, 'options');
            $restricted = $options instanceof Expr\Array_ && Code::isFalse(Code::arrayValue($options, 'allowed_classes'));

            $context->report(
                $this,
                $node,
                sprintf('%s is passed to %s()%s.', ucfirst($taint->describe()), $name, $restricted ? ' with allowed_classes => false, so objects are blocked but the parser is still exposed' : ', so the caller picks which objects get created'),
                severity: $restricted ? Severity::Low : null,
                confidence: $taint->confidence(),
            );

            return;
        }

        // Laravel's decrypt() unserializes after checking the MAC, so it is
        // only exploitable with a leaked APP_KEY, but that happens often.
        if ($name === 'decrypt' && Code::arg($node, 1, 'unserialize') === null) {
            $taint = $context->taintOf($payload, Sink::Deserialization);

            if ($taint !== null) {
                $context->report(
                    $this,
                    $node,
                    sprintf('%s is passed to decrypt(), which unserializes the result. Anyone holding the APP_KEY can turn this into code execution.', ucfirst($taint->describe())),
                    severity: Severity::Low,
                    confidence: Confidence::Medium,
                    fix: 'Use decryptString() and encryptString() for values that come back from the client.',
                );
            }
        }
    }
}
