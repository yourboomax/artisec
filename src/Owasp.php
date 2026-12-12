<?php

namespace Yourboomax\SecurityScanner;

/**
 * OWASP Top 10:2025.
 */
enum Owasp: string
{
    case A01 = 'A01:2025';
    case A02 = 'A02:2025';
    case A03 = 'A03:2025';
    case A04 = 'A04:2025';
    case A05 = 'A05:2025';
    case A06 = 'A06:2025';
    case A07 = 'A07:2025';
    case A08 = 'A08:2025';
    case A09 = 'A09:2025';
    case A10 = 'A10:2025';

    public function title(): string
    {
        return match ($this) {
            self::A01 => 'Broken Access Control',
            self::A02 => 'Security Misconfiguration',
            self::A03 => 'Software Supply Chain Failures',
            self::A04 => 'Cryptographic Failures',
            self::A05 => 'Injection',
            self::A06 => 'Insecure Design',
            self::A07 => 'Authentication Failures',
            self::A08 => 'Software or Data Integrity Failures',
            self::A09 => 'Security Logging and Alerting Failures',
            self::A10 => 'Mishandling of Exceptional Conditions',
        };
    }

    public function label(): string
    {
        return $this->value.' '.$this->title();
    }

    public function url(): string
    {
        return 'https://top10.owasp.org/2025/'.$this->name.'_2025-'.str_replace(' ', '_', $this->title()).'/';
    }
}
