<?php

namespace Yourboomax\SecurityScanner\Report;

use Symfony\Component\Console\Output\OutputInterface;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Finding;
use Yourboomax\SecurityScanner\ScanResult;

final class JsonReporter implements Reporter
{
    public function render(ScanResult $result, OutputInterface $output): void
    {
        $output->write(json_encode([
            'tool' => Brand::NAME,
            'version' => Brand::version(),
            'root' => $result->root,
            'summary' => [
                'files' => $result->filesScanned,
                'findings' => count($result->findings),
                'by_severity' => $result->countsBySeverity(),
                'ignored_inline' => $result->ignoredInline,
                'baselined' => $result->baselined,
                'below_min_confidence' => $result->belowConfidence,
                'seconds' => round($result->seconds, 3),
            ],
            'findings' => array_map(fn (Finding $finding): array => $finding->toArray(), $result->findings),
            'errors' => $result->errors,
            'notices' => $result->notices,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR)."\n", false, OutputInterface::OUTPUT_RAW);
    }
}
