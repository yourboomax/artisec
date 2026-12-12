<?php

return [
    'driver' => env('SESSION_DRIVER', 'database'),
    'lifetime' => 120,
    'secure' => false, // expect: insecure-session-cookie
    'http_only' => false, // expect: insecure-session-cookie
    'same_site' => env('SESSION_SAME_SITE', 'none'), // expect: insecure-session-cookie
];
