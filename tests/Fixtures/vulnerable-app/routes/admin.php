<?php

use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

// Loaded inside an auth group in bootstrap/app.php.
Route::post('/admin/users/{user}/promote', [UserController::class, 'promote']);
