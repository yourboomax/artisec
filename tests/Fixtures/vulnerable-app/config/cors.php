<?php

return [
    'paths' => ['api/*', 'sanctum/csrf-cookie'],
    'allowed_methods' => ['*'],
    'allowed_origins' => ['*'], // expect: cors-wildcard-credentials
    'allowed_headers' => ['*'],
    'supports_credentials' => true,
];
