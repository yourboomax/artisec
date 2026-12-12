<?php

use App\Http\Controllers\FileController;
use App\Http\Controllers\OrderController;
use App\Http\Controllers\SearchController;
use App\Http\Controllers\ToolController;
use App\Http\Controllers\UserController;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/search', [SearchController::class, 'index']);
Route::post('/orders', [OrderController::class, 'store']); // expect: route-missing-auth
Route::delete('/orders/{order}', [OrderController::class, 'destroy']); // expect: route-missing-auth
Route::resource('users', UserController::class); // expect: route-missing-auth

Route::post('/login', fn () => redirect('/'));
Route::post('/webhooks/payment', fn () => response()->noContent());

Route::middleware('auth')->group(function () {
    Route::post('/files', [FileController::class, 'upload']);
    Route::get('/tools/ping', [ToolController::class, 'ping']);
});

Route::get('/hello/{name}', function (Request $request, string $name) {
    return 'Hello '.$name; // expect: xss-response
});
