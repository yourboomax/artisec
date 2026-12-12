<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Project\SourceFile;

interface BladeRule extends Rule
{
    public function checkBlade(SourceFile $file, FindingCollector $findings): void;
}
