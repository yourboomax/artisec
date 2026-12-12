<?php

namespace Yourboomax\SecurityScanner\Console;

use Symfony\Component\Console\Application as SymfonyApplication;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Scanner;

final class Application extends SymfonyApplication
{
    public function __construct(?Scanner $scanner = null)
    {
        parent::__construct(Brand::NAME, Brand::version());

        $scanner ??= Scanner::withDefaultRules();

        // addCommands() exists in every supported Symfony version, unlike
        // add(), which Symfony 8 removed in favour of addCommand().
        $this->addCommands([new ScanCommand($scanner), new RulesCommand($scanner)]);
    }
}
