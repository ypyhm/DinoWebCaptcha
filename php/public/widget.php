<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/Api.php';

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    http_response_code(405);
    header('Allow: GET');
    return;
}
try {
    $ip = Api::resourceAddress();
    [$status,$body] = Api::powRequest('loader',['ip' => $ip]);
    http_response_code($status);
    header('Content-Type: ' . ($status === 200 ? 'application/javascript; charset=utf-8' : 'application/json'));
    echo $body;
} catch (Throwable $error) {
    http_response_code(503);
}
