<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\Project\SourceFile;

abstract class AbstractPhpRule extends AbstractRule implements PhpRule
{
    public function appliesTo(SourceFile $file): bool
    {
        return ! $file->isBlade();
    }
}
