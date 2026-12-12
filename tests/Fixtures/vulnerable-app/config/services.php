<?php

return [
    'payment' => [
        'merchant_id' => env('PAYMENT_MERCHANT_ID'),
        'server_key' => env('PAYMENT_SERVER_KEY', 'Prod8f2kQ7xLm4Zt9wRb'), // expect: hardcoded-secret
        'webhook_secret' => 'whk_5f4d3c2b1a0f9e8d7c6b5a4f', // expect: hardcoded-secret
    ],
    'shipping' => [
        'api_key' => env('SHIPPING_API_KEY'),
        'verify' => false, // expect: ssl-verification-disabled
    ],
];
