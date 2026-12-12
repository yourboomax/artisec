<?php

namespace Yourboomax\SecurityScanner\Report;

use Symfony\Component\Console\Output\OutputInterface;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\Rules\Rule;
use Yourboomax\SecurityScanner\ScanResult;

/**
 * SARIF 2.1.0, the format GitHub code scanning imports.
 */
final class SarifReporter implements Reporter
{
    /**
     * @param  list<Rule>  $rules
     */
    public function __construct(private readonly array $rules) {}

    public function render(ScanResult $result, OutputInterface $output): void
    {
        $index = [];
        $rules = [];

        foreach ($this->rules as $position => $rule) {
            $meta = $rule->meta();
            $index[$meta->id] = $position;
            $rules[] = [
                'id' => $meta->id,
                'name' => str_replace(' ', '', ucwords(str_replace('-', ' ', $meta->id))),
                'shortDescription' => ['text' => $meta->title],
                'fullDescription' => ['text' => $meta->summary],
                'helpUri' => $meta->docsUrl(),
                'help' => [
                    'text' => $meta->summary."\n\nFix: ".$meta->fix,
                    'markdown' => sprintf("%s\n\n**Fix:** %s\n\n%s (%s), OWASP %s. [Rule documentation](%s)", $meta->summary, $meta->fix, $meta->cweId(), $meta->cweTitle, $meta->owasp->label(), $meta->docsUrl()),
                ],
                'defaultConfiguration' => ['level' => $meta->severity->sarifLevel()],
                'properties' => [
                    'tags' => ['security', $meta->cweId(), 'external/cwe/cwe-'.$meta->cwe, 'OWASP-'.$meta->owasp->value],
                    'precision' => $meta->confidence->sarifPrecision(),
                    'security-severity' => $meta->severity->securitySeverityScore(),
                ],
            ];
        }

        $results = array_map(fn (Finding $finding): array => [
            'ruleId' => $finding->rule->id,
            'ruleIndex' => $index[$finding->rule->id] ?? 0,
            'level' => $finding->severity->sarifLevel(),
            'message' => ['text' => $finding->message.' Fix: '.$finding->fix],
            'locations' => [[
                'physicalLocation' => [
                    'artifactLocation' => ['uri' => $this->uri($finding->file), 'uriBaseId' => '%SRCROOT%'],
                    'region' => ['startLine' => $finding->line],
                ],
            ]],
            'partialFingerprints' => [Brand::NAME.'/v1' => $finding->fingerprint()],
            'properties' => [
                'severity' => $finding->severity->value,
                'confidence' => $finding->confidence->value,
                'security-severity' => $finding->severity->securitySeverityScore(),
            ],
        ], $result->findings);

        $sarif = [
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => [
                    'driver' => [
                        'name' => Brand::NAME,
                        'fullName' => Brand::DISPLAY_NAME,
                        'informationUri' => Brand::REPOSITORY_URL,
                        'version' => Brand::version(),
                        'rules' => $rules,
                    ],
                ],
                'originalUriBaseIds' => ['%SRCROOT%' => ['uri' => 'file://'.$this->uri(rtrim($result->root, '/')).'/']],
                'results' => $results,
                'invocations' => [[
                    'executionSuccessful' => true,
                    'toolExecutionNotifications' => array_map(fn (string $text): array => ['level' => 'warning', 'message' => ['text' => $text]], [...$result->errors, ...$result->notices]),
                ]],
            ]],
        ];

        $output->write(json_encode($sarif, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR)."\n", false, OutputInterface::OUTPUT_RAW);
    }

    private function uri(string $path): string
    {
        return implode('/', array_map('rawurlencode', explode('/', str_replace('\\', '/', $path))));
    }
}
