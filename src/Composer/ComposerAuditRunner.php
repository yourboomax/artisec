<?php

namespace Yourboomax\SecurityScanner\Composer;

interface ComposerAuditRunner
{
    /**
     * Decoded output of "composer audit --format=json" for the project.
     *
     * @return array<mixed>
     *
     * @throws ComposerAuditUnavailable when the audit cannot run
     */
    public function audit(string $root): array;
}
