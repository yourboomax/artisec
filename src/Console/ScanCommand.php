<?php

namespace Yourboomax\SecurityScanner\Console;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Output\StreamOutput;
use Yourboomax\SecurityScanner\Baseline;
use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Config\Config;
use Yourboomax\SecurityScanner\Config\ConfigException;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Report\ConsoleReporter;
use Yourboomax\SecurityScanner\Report\JsonReporter;
use Yourboomax\SecurityScanner\Report\MarkdownReporter;
use Yourboomax\SecurityScanner\Report\Reporter;
use Yourboomax\SecurityScanner\Report\SarifReporter;
use Yourboomax\SecurityScanner\Scanner;

final class ScanCommand extends Command
{
    public const EXIT_ISSUES = 1;

    public const EXIT_ERROR = 2;

    private const FORMATS = ['console', 'json', 'sarif', 'markdown'];

    public function __construct(private readonly Scanner $scanner)
    {
        parent::__construct('scan');
    }

    protected function configure(): void
    {
        $this
            ->setDescription('Scan a Laravel project for security issues')
            ->addArgument('path', InputArgument::OPTIONAL, 'Project root to scan', '.')
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'Output format: '.implode(', ', self::FORMATS), 'console')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Write the report to this file instead of stdout')
            ->addOption('config', 'c', InputOption::VALUE_REQUIRED, 'Config file (default: '.Brand::CONFIG_FILE.' in the project root)')
            ->addOption('baseline', 'b', InputOption::VALUE_REQUIRED, 'Baseline file of findings to ignore (default: '.Brand::BASELINE_FILE.' when it exists)')
            ->addOption('generate-baseline', null, InputOption::VALUE_OPTIONAL, 'Write every current finding to a baseline file and exit 0', false)
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Exit with 1 when an issue has this severity or worse: critical, high, medium, low, info or none')
            ->addOption('min-confidence', null, InputOption::VALUE_REQUIRED, 'Hide findings below this confidence: high, medium or low')
            ->addOption('rule', 'r', InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Run only these rules (repeatable)')
            ->addOption('skip-rule', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Do not run these rules (repeatable)')
            ->addOption('no-audit', null, InputOption::VALUE_NONE, 'Skip composer audit')
            ->setHelp(<<<'HELP'
                Exit codes: 0 when nothing reaches --fail-on, 1 when something does, 2 on errors.

                Ignore one line with a comment on it or on the line above:
                  // security-ignore sql-injection -- the column comes from an allow list
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $errors = $output instanceof ConsoleOutputInterface ? $output->getErrorOutput() : $output;

        try {
            $format = strtolower((string) $input->getOption('format'));

            if (! in_array($format, self::FORMATS, true)) {
                throw new ConfigException(sprintf('Unknown format "%s". Use one of: %s.', $format, implode(', ', self::FORMATS)));
            }

            $path = (string) $input->getArgument('path');

            if (! is_dir($path)) {
                throw new ConfigException(sprintf('"%s" is not a directory.', $path));
            }

            $root = (string) realpath($path);
            $configFile = $input->getOption('config');
            $config = Config::load($root, is_string($configFile) ? $configFile : null);
            $rules = array_values(array_filter((array) $input->getOption('rule'), 'is_string'));
            $known = array_map(fn ($rule): string => $rule->meta()->id, $this->scanner->rules());

            foreach ([...$rules, ...(array) $input->getOption('skip-rule')] as $id) {
                if (! in_array($id, $known, true)) {
                    throw new ConfigException(sprintf('Unknown rule "%s". Run the "rules" command for the list.', $id));
                }
            }

            $config = $config->withOverrides(
                onlyRules: $rules !== [] ? $rules : null,
                disabledRules: array_values(array_filter((array) $input->getOption('skip-rule'), 'is_string')),
                failOn: is_string($input->getOption('fail-on')) ? $input->getOption('fail-on') : null,
                minConfidence: is_string($input->getOption('min-confidence')) ? $input->getOption('min-confidence') : null,
                composerAudit: $input->getOption('no-audit') ? false : null,
            );

            $project = new Project($root, $config);
            $generate = $input->getOption('generate-baseline');

            if ($generate !== false) {
                $target = is_string($generate) && $generate !== '' ? $generate : $root.'/'.Brand::BASELINE_FILE;
                $result = $this->scanner->scan($project);
                Baseline::write($target, $result->findings);
                $errors->writeln(sprintf('<info>Wrote %d findings to %s.</info>', count($result->findings), $target));

                return Command::SUCCESS;
            }

            $result = $this->scanner->scan($project, $this->baseline($input, $config, $root));
        } catch (ConfigException|\RuntimeException|\InvalidArgumentException $error) {
            $errors->writeln('<error>'.$error->getMessage().'</error>');

            return self::EXIT_ERROR;
        }

        $reporter = $this->reporter($format, $config);
        $file = $input->getOption('output');

        if (is_string($file) && $file !== '') {
            $stream = @fopen($file, 'wb');

            if ($stream === false) {
                $errors->writeln(sprintf('<error>Could not write the report to "%s".</error>', $file));

                return self::EXIT_ERROR;
            }

            $reporter->render($result, new StreamOutput($stream, OutputInterface::VERBOSITY_NORMAL, $format === 'console' ? false : null));
            fclose($stream);

            // Keep CI logs readable when the report itself goes to a file.
            if ($format !== 'console') {
                (new ConsoleReporter($config->failOn))->render($result, $errors);
            }
        } else {
            $reporter->render($result, $output);
        }

        return $result->hasFindingsAtOrAbove($config->failOn) ? self::EXIT_ISSUES : Command::SUCCESS;
    }

    private function baseline(InputInterface $input, Config $config, string $root): ?Baseline
    {
        $option = $input->getOption('baseline');

        if (is_string($option) && $option !== '') {
            return Baseline::load($option);
        }

        if ($config->baseline !== null) {
            $path = str_starts_with($config->baseline, '/') ? $config->baseline : $root.'/'.$config->baseline;

            return Baseline::load($path);
        }

        return is_file($root.'/'.Brand::BASELINE_FILE) ? Baseline::load($root.'/'.Brand::BASELINE_FILE) : null;
    }

    private function reporter(string $format, Config $config): Reporter
    {
        return match ($format) {
            'json' => new JsonReporter,
            'sarif' => new SarifReporter($this->scanner->rules()),
            'markdown' => new MarkdownReporter,
            default => new ConsoleReporter($config->failOn),
        };
    }
}
