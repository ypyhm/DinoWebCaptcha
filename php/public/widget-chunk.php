<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/Api.php';

header('X-Content-Type-Options: nosniff');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
if ($_SERVER['REQUEST_METHOD'] === 'GET' && is_string($path) &&
    preg_match('~\A/widget-chunks/([a-f0-9]{16})/(b[a-f0-9]{12})\.js\z~', $path, $ids)) {
    try {
        $row = (new Api())->row('SELECT source FROM active_widget_chunks_v4 WHERE generation=? AND id=?', $ids[1], $ids[2]);
        if ($row) {
            header('Cache-Control: private, max-age=300, immutable');
            header('Content-Type: text/javascript; charset=utf-8');
            echo $row['source'];
            return;
        }
    } catch (Throwable $error) {
        error_log('Widget chunk unavailable: ' . get_class($error));
        http_response_code(503);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo '{"error":"unavailable"}';
        return;
    }
}
http_response_code(404);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
echo '{"error":"not_found"}';
