<?php

use App\Http\Controllers\CommentController;
use App\Http\Controllers\FileController;
use App\Http\Controllers\OrderController;
use App\Http\Controllers\SearchController;
use App\Http\Controllers\ToolController;
use App\Http\Controllers\UserController;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/search', [SearchController::class, 'index']);
Route::post('/orders', [OrderController::class, 'store']);
Route::delete('/comments/{comment}', [CommentController::class, 'destroy']);
Route::resource('users', UserController::class)->only(['store', 'update', 'destroy']);

Route::post('/login', fn () => redirect('/'));
Route::post('/register', [UserController::class, 'register']);
Route::post('/webhooks/payment', fn () => response()->noContent());

Route::middleware('auth')->group(function () {
    Route::post('/files', [FileController::class, 'upload']);
    Route::post('/posts', [UserController::class, 'publish']);
    Route::get('/tools/ping', [ToolController::class, 'ping']);
});

Route::group(['middleware' => ['auth:sanctum'], 'prefix' => 'api'], function () {
    Route::post('/tools/convert', [ToolController::class, 'convert']);
});

Route::get('/hello/{name}', function (Request $request, string $name) {
    return view('hello', ['name' => $name]);
});

Route::get('/count/{id}', function (int $id) {
    return 'Count: '.$id;
});
