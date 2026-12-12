<?php

namespace App\Providers;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Model::unguard(); // expect: mass-assignment

        Gate::define('viewTelescope', fn ($user = null) => true); // expect: debug-tools-exposed
    }
}
