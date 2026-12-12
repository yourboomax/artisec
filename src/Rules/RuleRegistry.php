<?php

namespace Yourboomax\SecurityScanner\Rules;

use Yourboomax\SecurityScanner\Composer\ComposerAuditRunner;
use Yourboomax\SecurityScanner\Composer\ProcessComposerAuditRunner;

/**
 * Every rule the scanner ships. Adding a rule means adding it here, writing
 * docs/rules/<id>.md and marking fixture lines with "expect: <id>".
 */
final class RuleRegistry
{
    /**
     * @return list<Rule>
     */
    public static function all(?ComposerAuditRunner $audit = null): array
    {
        return [
            new SqlInjectionRule,
            new CommandInjectionRule,
            new CodeInjectionRule,
            new InsecureDeserializationRule,
            new XssResponseRule,
            new BladeUnescapedOutputRule,
            new MassAssignmentRule,
            new PathTraversalRule,
            new SsrfRule,
            new OpenRedirectRule,
            new UploadMissingValidationRule,
            new UploadOriginalFilenameRule,
            new RouteMissingAuthRule,
            new CsrfExceptionWildcardRule,
            new HardcodedSecretRule,
            new AppKeyRule,
            new AppDebugEnabledRule,
            new EnvFileCommittedRule,
            new DebugToolsExposedRule,
            new WeakPasswordHashingRule,
            new InsecureRandomnessRule,
            new SslVerificationDisabledRule,
            new InsecureSessionCookieRule,
            new CorsWildcardCredentialsRule,
            new EnvOutsideConfigRule,
            new VulnerableDependencyRule($audit ?? new ProcessComposerAuditRunner),
        ];
    }
}
