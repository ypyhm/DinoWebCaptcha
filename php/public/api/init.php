<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';

Api::serve('init', static function (Api $api, object $request, string $generationId, string $transportKey): array {
    $mode = $request->mode ?? null;
    if (!in_array($mode, Api::protocol()['modes'], true)) throw new ApiError('invalid_mode', 400);
    $generation = $request->generation ?? null;
    if (!is_string($generation) || preg_match('/\A[a-f0-9]{16}\z/', $generation) !== 1) {
        throw new ApiError('generation_expired', 409);
    }
    $row = $api->row('SELECT retired FROM js_generations WHERE id=? AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?', $generation, $api->now);
    if (!$row) throw new ApiError('generation_expired', 409);
    if ($row['retired'] !== null) $api->limit('ip|' . $api->ip, $api->ipLimit, $api->retiredWeight);
    $env = Api::clientItems($generationId, $transportKey, $request->items ?? null);
    $limit = (int)$api->row('SELECT fp_limit FROM runtime_policy')['fp_limit'];
    $id = $generation . bin2hex(random_bytes(24));
    $key = random_bytes(32);
    $statement = $api->db->prepare('INSERT INTO challenges(id,mode,key,expires) VALUES(?,?,?,?)');
    $statement->bindValue(1, $id);
    $statement->bindValue(2, $mode);
    $statement->bindValue(3, $key, PDO::PARAM_LOB);
    $statement->bindValue(4, $api->now + 180, PDO::PARAM_INT);
    $statement->execute();
    try {
        return ['id' => $id, 'key' => base64_encode($key)] + $api->issueGate($id, $env, $limit);
    } catch (Throwable $error) {
        $api->statement('DELETE FROM challenges WHERE id=?', $id);
        throw $error;
    }
});
