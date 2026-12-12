<?php

namespace Yourboomax\SecurityScanner\Rules;

/**
 * Thrown when a rule cannot run in this environment, such as the composer
 * audit without composer. Reported as a notice, not as a crash.
 */
final class RuleSkipped extends \RuntimeException {}
