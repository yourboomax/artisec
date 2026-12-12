<?php

namespace Yourboomax\SecurityScanner\Report;

use Symfony\Component\Console\Output\OutputInterface;
use Yourboomax\SecurityScanner\ScanResult;

interface Reporter
{
    public function render(ScanResult $result, OutputInterface $output): void;
}
