<?php

namespace Database\Seeders;

use App\Models\User;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        Model::unguard();

        User::create(['name' => 'Demo', 'email' => 'demo@shop.test', 'password' => 'Demo12345!']);
    }
}
