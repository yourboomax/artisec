<?php

namespace Yourboomax\SecurityScanner\Project;

/**
 * Stands in for Git when the scan must not depend on repository state, as in
 * the fixture tests, which live inside this package's own repository.
 */
final class NoGit extends Git
{
    public function __construct()
    {
        parent::__construct('.');
    }

    public function isRepository(): bool
    {
        return false;
    }
}
