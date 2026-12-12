<?php

namespace App\Services;

class LegacyCrypto
{
    public const API_KEY = 'Qm7xP2vL9sR4tW8zK3nB'; // expect: hardcoded-secret

    public function check(string $password, string $stored): bool
    {
        return sha1($password) === $stored; // expect: weak-password-hashing
    }

    public function token(): string
    {
        return str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'); // expect: insecure-randomness
    }

    public function resetToken(): string
    {
        return md5(microtime()); // expect: insecure-randomness
    }
}
