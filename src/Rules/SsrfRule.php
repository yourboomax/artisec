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

final class SsrfRule extends AbstractPhpRule
{
    private const HTTP_METHODS = ['get' => 0, 'post' => 0, 'put' => 0, 'patch' => 0, 'delete' => 0, 'head' => 0, 'send' => 1];

    /** Functions that open a URL when given one. */
    private const FUNCTIONS = [
        'file_get_contents', 'fopen', 'curl_init', 'get_headers', 'getimagesize', 'simplexml_load_file',
        'exif_read_data', 'imagecreatefromjpeg', 'imagecreatefrompng', 'imagecreatefromgif', 'md5_file', 'sha1_file',
    ];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'ssrf',
            title: 'Server side request forgery',
            summary: 'The server fetches a URL that comes from user input, so an attacker can reach internal services, cloud metadata endpoints (169.254.169.254) or local files.',
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: 918,
            cweTitle: 'Server-Side Request Forgery (SSRF)',
            owasp: Owasp::A01,
            fix: 'Keep the scheme and host in code and let input choose only a path or an id. If users must give full URLs, allow list the hosts and block private, loopback and link local addresses after DNS resolution.',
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

        if ($taint === null || $taint->kind === TaintKind::UploadedFile) {
            return;
        }

        $context->report(
            $this,
            $node,
            sprintf('%s fetches a URL from %s. It can point at internal hosts, cloud metadata or file:// paths.', $label, $taint->describe()),
            confidence: $taint->confidence(),
        );
    }

    /**
     * @return array{string, Expr}|null
     */
    private function target(Node $node, PhpContext $context): ?array
    {
        if ($node instanceof Expr\FuncCall) {
            $name = Code::funcName($node);

            if ($name === 'curl_setopt' && $this->constantName(Code::arg($node, 1)) === 'CURLOPT_URL') {
                $url = Code::arg($node, 2);

                return $url !== null ? ['curl_setopt(CURLOPT_URL)', $url] : null;
            }

            if ($name !== null && in_array($name, self::FUNCTIONS, true)) {
                $url = Code::arg($node, 0);

                return $url !== null ? [$name.'()', $url] : null;
            }

            return null;
        }

        if ($node instanceof Expr\StaticCall || $node instanceof Expr\MethodCall) {
            $method = Code::methodName($node);

            if ($method === null) {
                return null;
            }

            $root = $node instanceof Expr\StaticCall ? $node : Code::chainRoot($node);
            $fromHttp = $root instanceof Expr\StaticCall && $context->isFacade($root->class, 'Http');

            if ($fromHttp && isset(self::HTTP_METHODS[$method])) {
                $url = Code::arg($node, self::HTTP_METHODS[$method], 'url');

                return $url !== null ? ['Http::'.Code::methodLabel($node).'()', $url] : null;
            }

            if ($fromHttp && $method === 'baseurl') {
                $url = Code::arg($node, 0);

                return $url !== null ? ['Http::baseUrl()', $url] : null;
            }

            // Guzzle: $client->request('GET', $url)
            if ($node instanceof Expr\MethodCall && in_array($method, ['request', 'requestasync'], true)
                && in_array(strtoupper((string) Code::stringValue(Code::arg($node, 0))), ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'], true)) {
                $url = Code::arg($node, 1);

                return $url !== null ? ['->request()', $url] : null;
            }

            return null;
        }

        if ($node instanceof Expr\New_ && Code::shortClassName($node->class) === 'Client') {
            $options = Code::arg($node, 0);
            $base = $options instanceof Expr\Array_ ? Code::arrayValue($options, 'base_uri') : null;

            return $base !== null ? ['new Client([base_uri])', $base] : null;
        }

        return null;
    }

    private function constantName(?Expr $expr): ?string
    {
        return $expr instanceof Expr\ConstFetch ? $expr->name->toString() : null;
    }
}
