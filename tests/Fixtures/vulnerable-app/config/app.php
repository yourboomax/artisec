<?php

return [
    'name' => env('APP_NAME', 'Shop'),
    'env' => env('APP_ENV', 'production'),
    'debug' => true, // expect: app-debug-enabled
    'key' => 'base64:Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE=', // expect: app-key-weak, hardcoded-secret
    'cipher' => 'AES-256-CBC',
];
