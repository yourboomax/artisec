<?php

namespace Yourboomax\SecurityScanner\Config;

use Yourboomax\SecurityScanner\Brand;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Severity;

/**
 * Settings from the JSON config file, then command line options on top.
 *
 * The config is JSON and never PHP on purpose: the scanner is meant to run on
 * code you do not trust yet, and loading a PHP config would execute it.
 */
final class Config
{
    /** Never worth scanning: dependencies, build output, caches. */
    public const ALWAYS_EXCLUDED = [
        '.git', 'vendor', 'node_modules', 'storage', 'bootstrap/cache', 'public/build', 'public/vendor',
        'public/hot', '.idea', '.vscode', '.phpunit.cache', '_ide_helper.php', '_ide_helper_models.php',
        '.phpstorm.meta.php',
    ];

    public const DEFAULT_EXCLUDE = ['tests'];

    private const KEYS = ['paths', 'exclude', 'rules', 'fail_on', 'min_confidence', 'baseline', 'composer_audit'];

    /**
     * @param  list<string>  $paths  Only scan these (relative to the project root). Empty means everything.
     * @param  list<string>  $exclude  Extra paths or glob patterns to skip, on top of ALWAYS_EXCLUDED.
     * @param  array<string, bool>  $enabledRules  Explicit on or off per rule id.
     * @param  array<string, Severity>  $severityOverrides
     * @param  list<string>|null  $onlyRules  When set, every other rule is off.
     * @param  Confidence  $minConfidence  Medium by default: low confidence findings are heuristics worth
     *                                     a review, but too noisy for a first run or a CI gate.
     */
    public function __construct(
        public readonly array $paths = [],
        public readonly array $exclude = self::DEFAULT_EXCLUDE,
        public readonly array $enabledRules = [],
        public readonly array $severityOverrides = [],
        public readonly ?array $onlyRules = null,
        public readonly ?Severity $failOn = Severity::High,
        public readonly Confidence $minConfidence = Confidence::Medium,
        public readonly ?string $baseline = null,
        public readonly bool $composerAudit = true,
        public readonly ?string $source = null,
    ) {}

    /**
     * Reads the given file, or the default config file in the project root
     * when there is one.
     */
    public static function load(string $root, ?string $file = null): self
    {
        $path = $file ?? rtrim($root, '/').'/'.Brand::CONFIG_FILE;

        if (! is_file($path)) {
            if ($file !== null) {
                throw new ConfigException(sprintf('Config file "%s" does not exist.', $file));
            }

            return new self;
        }

        $data = json_decode((string) file_get_contents($path), true);

        if (! is_array($data)) {
            throw new ConfigException(sprintf('Config file "%s" is not valid JSON: %s.', $path, json_last_error_msg()));
        }

        return self::fromArray($data, $path);
    }

    /**
     * @param  array<mixed>  $data
     */
    public static function fromArray(array $data, ?string $source = null): self
    {
        $where = $source ?? 'config';

        foreach (array_keys($data) as $key) {
            if ($key === '$schema') {
                continue;
            }
            if (! in_array($key, self::KEYS, true)) {
                throw new ConfigException(sprintf('Unknown key "%s" in %s. Known keys: %s.', $key, $where, implode(', ', self::KEYS)));
            }
        }

        $enabled = [];
        $severities = [];
        $rules = $data['rules'] ?? [];

        if (! is_array($rules)) {
            throw new ConfigException(sprintf('"rules" in %s must be an object of rule ids.', $where));
        }

        foreach ($rules as $id => $setting) {
            $id = (string) $id;

            if (is_bool($setting)) {
                $enabled[$id] = $setting;

                continue;
            }

            if (! is_array($setting)) {
                throw new ConfigException(sprintf('Rule "%s" in %s must be true, false or an object.', $id, $where));
            }

            if (isset($setting['enabled'])) {
                $enabled[$id] = (bool) $setting['enabled'];
            }

            if (isset($setting['severity'])) {
                $severities[$id] = self::severity((string) $setting['severity'], $where);
            }
        }

        return new self(
            paths: self::stringList($data['paths'] ?? [], 'paths', $where),
            exclude: self::stringList($data['exclude'] ?? self::DEFAULT_EXCLUDE, 'exclude', $where),
            enabledRules: $enabled,
            severityOverrides: $severities,
            failOn: self::failOn((string) ($data['fail_on'] ?? 'high'), $where),
            minConfidence: self::confidence((string) ($data['min_confidence'] ?? 'medium'), $where),
            baseline: isset($data['baseline']) ? (string) $data['baseline'] : null,
            composerAudit: (bool) ($data['composer_audit'] ?? true),
            source: $source,
        );
    }

    public function isRuleEnabled(string $id): bool
    {
        if ($this->onlyRules !== null) {
            return in_array($id, $this->onlyRules, true);
        }

        return $this->enabledRules[$id] ?? true;
    }

    /**
     * @param  list<string>|null  $onlyRules
     * @param  list<string>  $disabledRules
     */
    public function withOverrides(
        ?array $onlyRules = null,
        array $disabledRules = [],
        ?string $failOn = null,
        ?string $minConfidence = null,
        ?string $baseline = null,
        ?bool $composerAudit = null,
    ): self {
        $enabled = $this->enabledRules;
        foreach ($disabledRules as $id) {
            $enabled[$id] = false;
        }

        return new self(
            paths: $this->paths,
            exclude: $this->exclude,
            enabledRules: $enabled,
            severityOverrides: $this->severityOverrides,
            onlyRules: $onlyRules ?? $this->onlyRules,
            failOn: $failOn !== null ? self::failOn($failOn, 'the command line') : $this->failOn,
            minConfidence: $minConfidence !== null ? self::confidence($minConfidence, 'the command line') : $this->minConfidence,
            baseline: $baseline ?? $this->baseline,
            composerAudit: $composerAudit ?? $this->composerAudit,
            source: $this->source,
        );
    }

    /**
     * @return list<string>
     */
    private static function stringList(mixed $value, string $key, string $where): array
    {
        if (! is_array($value)) {
            throw new ConfigException(sprintf('"%s" in %s must be a list of paths.', $key, $where));
        }

        return array_values(array_map(fn ($path): string => trim(str_replace('\\', '/', (string) $path), '/'), $value));
    }

    private static function failOn(string $value, string $where): ?Severity
    {
        if (strtolower($value) === 'none') {
            return null;
        }

        return self::severity($value, $where);
    }

    private static function severity(string $value, string $where): Severity
    {
        try {
            return Severity::fromName($value);
        } catch (\InvalidArgumentException $error) {
            throw new ConfigException($error->getMessage().' (in '.$where.')');
        }
    }

    private static function confidence(string $value, string $where): Confidence
    {
        try {
            return Confidence::fromName($value);
        } catch (\InvalidArgumentException $error) {
            throw new ConfigException($error->getMessage().' (in '.$where.')');
        }
    }
}
