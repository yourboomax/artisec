<?php

namespace App\Services;

use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

class PasswordService
{
    public function __construct(private readonly string $apiKey = '') {}

    public function check(string $password, string $stored): bool
    {
        return Hash::check($password, $stored);
    }

    public function token(): string
    {
        return Str::random(40);
    }

    public function resetToken(): string
    {
        return hash('sha256', Str::random(40));
    }

    public function cacheKey(string $name): string
    {
        return 'search_'.md5($name).'_'.mt_rand(1, 3);
    }
}
