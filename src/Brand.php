<?php

namespace Yourboomax\SecurityScanner;

use Composer\InstalledVersions;

/**
 * Every user facing name lives here, so a rename touches this file,
 * composer.json and the file name in bin/ (tools/rename.php does all three).
 */
final class Brand
{
    public const NAME = 'laravel-security-scanner';

    public const DISPLAY_NAME = 'Laravel Security Scanner';

    public const VENDOR = 'yourboomax';

    public const PACKAGE = self::VENDOR.'/'.self::NAME;

    public const REPOSITORY_URL = 'https://github.com/'.self::PACKAGE;

    public const CONFIG_FILE = self::NAME.'.json';

    public const BASELINE_FILE = self::NAME.'-baseline.json';

    public const IGNORE_TAG = 'security-ignore';

    public static function version(): string
    {
        if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled(self::PACKAGE)) {
            $version = InstalledVersions::getPrettyVersion(self::PACKAGE) ?? 'dev';

            // A clone of this repository is the root package and has no version.
            return str_contains($version, 'no-version-set') ? 'dev' : $version;
        }

        return 'dev';
    }

    public static function ruleDocsUrl(string $ruleId): string
    {
        return self::REPOSITORY_URL.'/blob/main/docs/rules/'.$ruleId.'.md';
    }
}
