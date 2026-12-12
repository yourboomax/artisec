<?php

return [
    'payment' => [
        'merchant_id' => env('PAYMENT_MERCHANT_ID'),
        'server_key' => env('PAYMENT_SERVER_KEY'),
        'webhook_secret' => env('PAYMENT_WEBHOOK_SECRET'),
        'password_field' => 'password',
    ],
    'shipping' => [
        'api_key' => env('SHIPPING_API_KEY'),
        'verify' => storage_path('certs/shipping-ca.pem'),
    ],
    'maintenance' => (bool) env('MAINTENANCE_MODE', false),
];
