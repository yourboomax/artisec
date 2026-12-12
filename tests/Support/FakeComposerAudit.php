<?php

namespace Yourboomax\SecurityScanner\Tests\Support;

use Yourboomax\SecurityScanner\Composer\ComposerAuditRunner;
use Yourboomax\SecurityScanner\Composer\ComposerAuditUnavailable;

/**
 * Answers like "composer audit" would, from a fixed table of vulnerable
 * versions, so the tests never need the network.
 */
final class FakeComposerAudit implements ComposerAuditRunner
{
    /** @var array<string, array{version: string, advisories: list<array<string, mixed>>}> */
    private const VULNERABLE = [
        'guzzlehttp/guzzle' => [
            'version' => '7.4.0',
            'advisories' => [
                ['advisoryId' => 'PKSA-fixture-1', 'cve' => 'CVE-2022-29248', 'title' => 'Cross-domain cookie leakage', 'link' => 'https://github.com/guzzle/guzzle/security/advisories/GHSA-cwmx-hcrq-mhc3', 'severity' => 'high'],
                ['advisoryId' => 'PKSA-fixture-2', 'cve' => 'CVE-2022-31042', 'title' => 'Failure to strip the Cookie header on change in host or HTTP downgrade', 'link' => 'https://github.com/guzzle/guzzle/security/advisories/GHSA-f2wf-25xc-69c9', 'severity' => 'medium'],
            ],
        ],
    ];

    public int $calls = 0;

    public function __construct(private readonly bool $available = true) {}

    public function audit(string $root): array
    {
        $this->calls++;

        if (! $this->available) {
            throw new ComposerAuditUnavailable('composer is not on PATH, so dependencies were not audited.');
        }

        $lock = json_decode((string) file_get_contents($root.'/composer.lock'), true);
        $advisories = [];

        foreach ($lock['packages'] ?? [] as $package) {
            $known = self::VULNERABLE[$package['name']] ?? null;

            if ($known !== null && $known['version'] === $package['version']) {
                $advisories[$package['name']] = $known['advisories'];
            }
        }

        return ['advisories' => $advisories, 'abandoned' => []];
    }
}
