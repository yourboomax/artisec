<?php

namespace Yourboomax\SecurityScanner\Console;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Yourboomax\SecurityScanner\Rules\Rule;
use Yourboomax\SecurityScanner\Scanner;

final class RulesCommand extends Command
{
    public function __construct(private readonly Scanner $scanner)
    {
        parent::__construct('rules');
    }

    protected function configure(): void
    {
        $this
            ->setDescription('List every rule with its severity, confidence, CWE and OWASP category')
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'table, markdown or json', 'table');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $metas = array_map(fn (Rule $rule) => $rule->meta(), $this->scanner->rules());

        switch ($input->getOption('format')) {
            case 'json':
                $output->writeln((string) json_encode(array_map(fn ($meta): array => [
                    'id' => $meta->id,
                    'title' => $meta->title,
                    'severity' => $meta->severity->value,
                    'confidence' => $meta->confidence->value,
                    'cwe' => $meta->cweId(),
                    'owasp' => $meta->owasp->value,
                    'summary' => $meta->summary,
                    'docs' => $meta->docsUrl(),
                ], $metas), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), OutputInterface::OUTPUT_RAW);

                return Command::SUCCESS;

            case 'markdown':
                $output->writeln('| Rule | What it finds | Severity | Confidence | CWE | OWASP 2025 |', OutputInterface::OUTPUT_RAW);
                $output->writeln('| --- | --- | --- | --- | --- | --- |', OutputInterface::OUTPUT_RAW);
                foreach ($metas as $meta) {
                    $output->writeln(sprintf(
                        '| [`%s`](docs/rules/%s.md) | %s | %s | %s | [%s](%s) | %s |',
                        $meta->id,
                        $meta->id,
                        $meta->title,
                        ucfirst($meta->severity->value),
                        ucfirst($meta->confidence->value),
                        $meta->cweId(),
                        $meta->cweUrl(),
                        $meta->owasp->label(),
                    ), OutputInterface::OUTPUT_RAW);
                }

                return Command::SUCCESS;

            default:
                $table = new Table($output);
                $table->setHeaders(['Rule', 'Severity', 'Confidence', 'CWE', 'OWASP', 'Title']);
                foreach ($metas as $meta) {
                    $table->addRow([$meta->id, $meta->severity->value, $meta->confidence->value, $meta->cweId(), $meta->owasp->value, $meta->title]);
                }
                $table->render();

                return Command::SUCCESS;
        }
    }
}
