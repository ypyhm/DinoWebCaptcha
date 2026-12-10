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
    $api = new Api();
    $ready = $api->row('SELECT widget FROM current_widget_v7_split');
    if ($ready) {
        header('Content-Type: text/javascript; charset=utf-8');
        echo $ready['widget'];
        return;
    }
} catch (Throwable $error) {
    error_log('Widget storage unavailable: ' . get_class($error));
}
$root = dirname(__DIR__, 2);
$command = [getenv('DINO_NODE') ?: 'node', $root . '/web/generations.cjs', Api::databasePath()];
$process = function_exists('proc_open') ? @proc_open($command, [1 => ['pipe', 'w'],
    2 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'a']], $pipes) : false;
if (is_resource($process)) {
    $body = stream_get_contents($pipes[1], 350000);
    fclose($pipes[1]);
    if (proc_close($process) === 0 && $body !== false && $body !== '') {
        header('Content-Type: text/javascript; charset=utf-8');
        echo $body;
        return;
    }
}
http_response_code(503);
header('Content-Type: application/json; charset=utf-8');
echo '{"error":"unavailable"}';
