<?php

use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

Route::post('/admin/users/{user}/promote', [UserController::class, 'update']);
