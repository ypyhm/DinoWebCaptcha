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
    [$status,$body] = Api::powRequest('loader',[]);
    http_response_code($status);
    header('Content-Type: application/javascript; charset=utf-8');
    if ($status === 200) echo $body;
} catch (Throwable $error) {
    http_response_code(503);
}
