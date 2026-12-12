<?php

namespace Yourboomax\SecurityScanner\Rules\Support;

/**
 * Tells real looking secrets from placeholders, field names and the like.
 */
final class SecretValue
{
    /** Formats with a known prefix, so a match is almost never a false positive. */
    private const PATTERNS = [
        'Anthropic API key' => '/\bsk-ant-[A-Za-z0-9_-]{32,}/',
        'Stripe live secret key' => '/\b[sr]k_live_[0-9a-zA-Z]{20,}/',
        'AWS access key id' => '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
        'GitHub token' => '/\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/',
        'Slack token' => '/\bxox[abposr]-[0-9A-Za-z-]{10,}/',
        'Slack webhook URL' => '#https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{20,}#',
        'Discord webhook URL' => '#https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{60,}#',
        'Google API key' => '/\bAIza[0-9A-Za-z_-]{35}\b/',
        'private key' => '/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/',
        'SendGrid API key' => '/\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/',
        'Midtrans server key' => '/\b(?:SB-)?Mid-server-[A-Za-z0-9_-]{16,}/',
        'Xendit secret key' => '/\bxnd_(?:production|development)_[A-Za-z0-9]{20,}/',
        'OpenAI API key' => '/\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}/',
        'Telegram bot token' => '/\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/',
        'Mailgun API key' => '/\bkey-[0-9a-f]{32}\b/',
        'Twilio API key' => '/\bSK[0-9a-f]{32}\b/',
        'Laravel APP_KEY' => '#\bbase64:[A-Za-z0-9+/]{43}=#',
    ];

    /** Words in a name that mark the value as a credential. */
    private const SECRET_WORDS = ['password', 'passwd', 'pwd', 'secret', 'token', 'apikey', 'credential', 'credentials', 'passphrase'];

    /** Second words that make "key" a credential: api key, private key, server key. */
    private const KEY_QUALIFIERS = ['api', 'private', 'access', 'server', 'secret', 'client', 'auth', 'signing', 'encryption', 'merchant', 'license', 'app'];

    /** Words that mean the value describes a credential rather than being one. */
    private const DESCRIPTIVE_WORDS = [
        'field', 'column', 'name', 'label', 'placeholder', 'rule', 'rules', 'type', 'input', 'url', 'uri', 'route',
        'path', 'header', 'param', 'parameter', 'attribute', 'length', 'min', 'max', 'expires', 'expire', 'expiry',
        'ttl', 'lifetime', 'table', 'prefix', 'driver', 'provider', 'broker', 'store', 'connection', 'confirmation',
        'hint', 'policy', 'cookie', 'storage', 'guard', 'mode', 'format', 'timeout', 'enabled', 'enable', 'required',
        'regex', 'pattern', 'validation', 'message', 'error', 'text', 'title', 'description', 'reset', 'request',
        'response', 'view', 'template', 'class', 'model', 'method', 'endpoint', 'scope', 'scopes', 'id', 'key_id',
        'hash', 'algo', 'algorithm', 'cipher', 'length', 'size', 'count', 'limit', 'event', 'channel', 'queue',
        'option', 'options', 'flag', 'status', 'state', 'action', 'icon', 'lang', 'locale', 'translation', 'csrf',
        'xsrf', 'old', 'current', 'new', 'repeat', 'visible', 'show', 'toggle', 'strength',
    ];

    private const PLACEHOLDER = '/^(?:your[\w-]*|my[\w-]*|changeme|change[_-]?me|change[_-]?this|replace[\w-]*|enter[\w-]*|insert[\w-]*|example[\w-]*|sample[\w-]*|dummy[\w-]*|fake[\w-]*|test[\w-]*|demo[\w-]*|todo|tbd|none|null|nil|empty|default|placeholder|secret|password|passwd|pass|pwd|token|key|apikey|api[_-]key|root|admin|user|guest|laravel|homestead|forge|sail|postgres|mysql|redis|xxx+|\*+|\.+|-+|0+|1234\w*|abc\w*|qwerty|foobar|foo|bar|baz|hashed)$/i';

    /**
     * The known token type a string contains, if any.
     */
    public static function knownToken(string $value): ?string
    {
        if (strlen($value) < 16) {
            return null;
        }

        foreach (self::PATTERNS as $label => $pattern) {
            if (preg_match($pattern, $value) && ! self::looksLikeExample($value)) {
                // A key needs a body: a header around "1234" is a placeholder.
                if ($label === 'private key' && ! preg_match('/PRIVATE KEY(?: BLOCK)?-----\s*[A-Za-z0-9+\/=\s]{64,}/', $value)) {
                    continue;
                }

                return $label;
            }
        }

        return null;
    }

    public static function isSecretName(string $name): bool
    {
        $words = Names::words($name);

        if ($words === [] || array_intersect($words, self::DESCRIPTIVE_WORDS) !== []) {
            return false;
        }

        if (array_intersect($words, self::SECRET_WORDS) !== []) {
            return true;
        }

        return in_array('key', $words, true) && array_intersect($words, self::KEY_QUALIFIERS) !== [];
    }

    /**
     * True for values that look like a real credential: long enough, no
     * spaces, not a placeholder, an identifier, a rule string or a path.
     */
    public static function looksReal(string $value): bool
    {
        $length = strlen($value);

        if ($length < 8 || $length > 256 || preg_match('/\s/', $value)) {
            return false;
        }

        if (preg_match(self::PLACEHOLDER, $value) || self::looksLikeExample($value)) {
            return false;
        }

        // ENV_NAMES, config.keys, Class\Names, validation|rules, paths and URLs.
        if (preg_match('/^[A-Z][A-Z0-9_]+$/', $value) || preg_match('/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/', $value)
            || str_contains($value, '\\') || str_contains($value, '|') || preg_match('#^(/|\./|https?://|[a-z]+:)#i', $value)
            || preg_match('/^\$2[aby]\$\d{2}\$/', $value) || preg_match('/^\{\{.*\}\}$|^:\w+$|^%\w+%$/', $value)
            || preg_match('#^[a-z0-9_.-]+(/[a-z0-9_.-]+)+$#', $value) || preg_match('/^#?[a-z]+([_.-][a-z]+)+$/', $value)) {
            return false;
        }

        $hasLetter = (bool) preg_match('/[A-Za-z]/', $value);
        $hasDigit = (bool) preg_match('/\d/', $value);

        return ($hasLetter && $hasDigit && self::entropy($value) >= 2.8) || ($length >= 20 && self::entropy($value) >= 3.5);
    }

    private static function looksLikeExample(string $value): bool
    {
        return (bool) preg_match('/example|xxxx|your[_-]|change[_-]?me|placeholder|dummy|<[^>]+>|\{[^}]+\}|\.\.\./i', $value);
    }

    /**
     * Shannon entropy in bits per character.
     */
    public static function entropy(string $value): float
    {
        $length = strlen($value);

        if ($length === 0) {
            return 0.0;
        }

        $entropy = 0.0;
        foreach (count_chars($value, 1) as $count) {
            $probability = $count / $length;
            $entropy -= $probability * log($probability, 2);
        }

        return $entropy;
    }
}
