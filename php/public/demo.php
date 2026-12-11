<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/Api.php';

$path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
$types = ['/' => 'text/html', '/demo.html' => 'text/html', '/demo.css' => 'text/css',
    '/demo.js' => 'application/javascript', '/LICENSE' => 'text/plain'];
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET' || !isset($types[$path])) {
    http_response_code(404);
    return;
}
try {
    [$status, $body] = Api::powRequest('public-demo', ['page' => $path]);
    http_response_code($status);
    header('Content-Type: ' . ($status === 200 ? $types[$path] : 'text/plain') . '; charset=utf-8');
    echo $body;
} catch (Throwable $error) {
    http_response_code(503);
}
