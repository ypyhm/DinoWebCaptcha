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
    new Api();
    $command = [getenv('DINO_NODE') ?: 'node', dirname(__DIR__, 2) . '/web/delivery.cjs', Api::databasePath(),
        $ids[1], $_SERVER['HTTP_X_DINO_SALT'] ?? '', $_SERVER['HTTP_X_DINO_NONCE'] ?? ''];
    $process = proc_open($command, [1 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
    if (!is_resource($process)) throw new RuntimeException();
    try {
        stream_set_blocking($pipes[1], false);
        $wire = '';
        $deadline = microtime(true) + 8;
        do {
            $wire .= stream_get_contents($pipes[1], 400000 - strlen($wire));
            if (feof($pipes[1])) break;
            if (microtime(true) >= $deadline || strlen($wire) >= 400000) {
                proc_terminate($process);
                throw new RuntimeException();
            }
            usleep(10000);
        } while (true);
    } finally {
        fclose($pipes[1]);
        $exit = proc_close($process);
    }
    if ($exit !== 0) throw new RuntimeException();
    $result = json_decode($wire, true, flags: JSON_THROW_ON_ERROR);
    http_response_code($result['status']);
    echo json_encode($result['body'], JSON_THROW_ON_ERROR);
} catch (Throwable $error) {
    http_response_code(503);
    echo '{"error":"unavailable"}';
}
