<?php

namespace Yourboomax\SecurityScanner;

/**
 * Reads ignore comments on the finding's line or the line above it:
 *
 *     // security-ignore sql-injection -- the column comes from an allow list
 *     {{-- security-ignore blade-unescaped-output --}}
 *     # security-ignore app-debug-enabled
 *
 * Without a known rule id the comment silences every rule on that line.
 * Text after "--" is the reason and is ignored.
 */
final class InlineIgnore
{
    /**
     * @param  list<string>  $knownRuleIds
     */
    public function __construct(private readonly array $knownRuleIds) {}

    public function suppresses(Finding $finding, string $line, string $previousLine): bool
    {
        foreach ([$line, $previousLine] as $text) {
            $ids = $this->idsIn($text);

            if ($ids !== null && ($ids === [] || in_array($finding->rule->id, $ids, true))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>|null null when the line has no ignore comment,
     *                           an empty list when it silences every rule
     */
    private function idsIn(string $text): ?array
    {
        $position = stripos($text, Brand::IGNORE_TAG);

        if ($position === false) {
            return null;
        }

        $after = substr($text, $position + strlen(Brand::IGNORE_TAG));

        if ($after !== '' && preg_match('/^[\w-]/', $after)) {
            return null;
        }

        $after = preg_split('/--|\*\/|}}|\?>/', $after, 2)[0] ?? '';
        $tokens = preg_split('/[\s,:]+/', strtolower($after), -1, PREG_SPLIT_NO_EMPTY) ?: [];

        return array_values(array_intersect($tokens, $this->knownRuleIds));
    }
}
