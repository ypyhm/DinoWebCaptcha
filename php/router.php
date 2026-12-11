<?php
declare(strict_types=1);

$path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
if (in_array($path, ['/', '/demo.html', '/demo.css', '/demo.js', '/LICENSE'], true)) {
    require __DIR__ . '/public/demo.php';
    return;
}
if ($path === '/hashwx.wasm' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    $file = __DIR__ . '/../vendor/hashwx/hashwx.wasm';
    if (!is_file($file)) { http_response_code(503); return; }
    header('Content-Type: application/wasm');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: public, max-age=3600');
    readfile($file);
    return;
}
if ($path === '/load.js' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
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
