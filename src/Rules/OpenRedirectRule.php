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
use Yourboomax\SecurityScanner\Rules\Support\UrlTarget;
use Yourboomax\SecurityScanner\Severity;

final class OpenRedirectRule extends AbstractPhpRule
{
    private const REDIRECT_METHODS = ['to', 'away', 'redirectto', 'settargeturl'];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'open-redirect',
            title: 'Open redirect',
            summary: 'The redirect target comes from user input, so a link on your domain can send visitors to a phishing site, or leak OAuth codes and tokens in the URL.',
            severity: Severity::Medium,
            confidence: Confidence::High,
            cwe: 601,
            cweTitle: "URL Redirection to Untrusted Site ('Open Redirect')",
            owasp: Owasp::A01,
            fix: 'Redirect to a named route, or check the target against an allow list of hosts. For "return to" links, accept only paths that start with a single "/".',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        $target = $this->target($node, $context);

        if ($target === null) {
            return;
        }

        [$label, $url] = $target;

        if (UrlTarget::hasFixedHost($url)) {
            return;
        }

        $taint = $context->taintOf($url, Sink::Url);

        // Route parameters match [^/]+ by default, so "/".$param cannot
        // become "//evil.test".
        if ($taint !== null && $taint->kind === TaintKind::RouteParameter && $this->startsWithSlash($url)) {
            return;
        }

        if ($taint !== null) {
            $context->report(
                $this,
                $node,
                sprintf('%s() redirects to %s. An attacker can link to your site and land the visitor on any domain.', $label, $taint->describe()),
                confidence: $taint->confidence(),
            );
        }
    }

    /**
     * @return array{string, Expr}|null
     */
    private function target(Node $node, PhpContext $context): ?array
    {
        if ($node instanceof Expr\FuncCall) {
            $name = Code::funcName($node);
            $first = Code::arg($node, 0);

            if ($name === 'redirect' && $first !== null) {
                return ['redirect', $first];
            }

            if ($name === 'header' && $first !== null && $this->isLocationHeader($first)) {
                return ['header', $first];
            }

            return null;
        }

        if ($node instanceof Expr\MethodCall) {
            $method = Code::methodName($node);
            $first = Code::arg($node, 0);

            if ($first === null || ! in_array($method, self::REDIRECT_METHODS, true)) {
                return null;
            }

            $root = Code::chainRoot($node);
            $fromHelper = $root instanceof Expr\FuncCall && in_array(Code::funcName($root), ['redirect', 'response'], true);
            $fromFacade = $root instanceof Expr\StaticCall && ($context->isFacade($root->class, 'Redirect') || $context->isFacade($root->class, 'Response'));

            return $fromHelper || $fromFacade || $method === 'settargeturl' ? [Code::methodLabel($node), $first] : null;
        }

        if ($node instanceof Expr\StaticCall) {
            $method = Code::methodName($node);
            $first = Code::arg($node, 0);

            return $first !== null && in_array($method, ['to', 'away'], true) && $context->isFacade($node->class, 'Redirect')
                ? ['Redirect::'.Code::methodLabel($node), $first]
                : null;
        }

        if ($node instanceof Expr\New_ && Code::shortClassName($node->class) === 'RedirectResponse') {
            $first = Code::arg($node, 0);

            return $first !== null ? ['new RedirectResponse', $first] : null;
        }

        return null;
    }

    private function startsWithSlash(Expr $url): bool
    {
        while ($url instanceof Expr\BinaryOp\Concat) {
            $url = $url->left;
        }

        $first = $url instanceof Node\Scalar\InterpolatedString ? ($url->parts[0] ?? null) : $url;
        $text = $first instanceof Node\InterpolatedStringPart ? $first->value : Code::stringValue($first);

        return $text !== null && str_starts_with($text, '/');
    }

    private function isLocationHeader(Expr $value): bool
    {
        while ($value instanceof Expr\BinaryOp\Concat) {
            $value = $value->left;
        }

        $text = Code::stringValue($value);

        if ($value instanceof Node\Scalar\InterpolatedString && ($value->parts[0] ?? null) instanceof Node\InterpolatedStringPart) {
            $text = $value->parts[0]->value;
        }

        return $text !== null && stripos(ltrim($text), 'location:') === 0;
    }
}
