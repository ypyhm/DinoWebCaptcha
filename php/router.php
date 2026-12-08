<?php
declare(strict_types=1);

$path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
if ($path === '/widget.js' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    require __DIR__ . '/public/widget.php';
    return;
}
if (is_string($path) && str_starts_with($path, '/widget-chunks/')) {
    require __DIR__ . '/public/widget-chunk.php';
    return;
}
if (is_string($path) && preg_match('~\A/api/(init|puzzle|verify|token)\z~', $path, $matches)) {
    require __DIR__ . '/public/api/' . $matches[1] . '.php';
    return;
}
http_response_code(404);
header('Content-Type: application/json; charset=utf-8');
echo '{"error":"not_found"}';
