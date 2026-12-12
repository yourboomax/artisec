<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Project\Project;

/**
 * For checks that need more than one file at a time, or files that are not
 * PHP or Blade: env files, git state, composer metadata, route tables.
 */
interface ProjectRule extends Rule
{
    public function checkProject(Project $project, FindingCollector $findings): void;
}
