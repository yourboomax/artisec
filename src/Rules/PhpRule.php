<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\SourceFile;

/**
 * Sees every node of every PHP file in one shared traversal, so a scan parses
 * and walks each file once no matter how many rules are enabled.
 */
interface PhpRule extends Rule
{
    public function appliesTo(SourceFile $file): bool;

    public function visit(Node $node, PhpContext $context): void;
}
