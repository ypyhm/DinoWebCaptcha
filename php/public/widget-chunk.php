<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/Api.php';

header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header('Content-Type: application/json; charset=utf-8');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET' || !is_string($path) ||
    !preg_match('~\A/widget-chunks/([a-f0-9]{16})/bundle\z~', $path, $ids)) {
    http_response_code(404);
    echo '{"error":"not_found"}';
    return;
}
try {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if ($ip === getenv('DINO_TRUSTED_PROXY') && filter_var($_SERVER['HTTP_X_REAL_IP'] ?? '',FILTER_VALIDATE_IP)) $ip = $_SERVER['HTTP_X_REAL_IP'];
    [$status, $body] = Api::powRequest('bundle', ['generation' => $ids[1],
        'salt' => $_SERVER['HTTP_X_DINO_SALT'] ?? '', 'nonce' => $_SERVER['HTTP_X_DINO_NONCE'] ?? '',
        'algorithm' => $_SERVER['HTTP_X_DINO_POW'] ?? '', 'ip' => $ip, 'format' => $_SERVER['HTTP_X_DINO_FORMAT'] ?? '']);
    http_response_code($status);
    echo $body;
} catch (Throwable $error) {
    http_response_code(503);
    echo '{"error":"unavailable"}';
}
