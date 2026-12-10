<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';

Api::serve('init', static function (Api $api, object $request, string $generationId, string $transportKey): array {
    $context = [
        'mode' => $request->mode ?? 'auto', 'site_key' => $request->site_key ?? null,
        'purpose' => $request->purpose ?? 'verify',
        'origin' => $_SERVER['HTTP_ORIGIN'] ?? ('http://' . ($_SERVER['HTTP_HOST'] ?? '')),
    ];
    if (isset($request->allowed_modes)) $context['allowed_modes'] = $request->allowed_modes;
    foreach (['flow', 'flow_exp', 'flow_proof'] as $field) {
        if (property_exists($request, $field)) $context[$field] = $request->$field;
    }
    [$status, $body] = Api::powRequest('site', ['context' => json_encode($context), 'source' => $api->sourceSubject()]);
    $scope = json_decode($body, true);
    if ($status !== 200) throw new ApiError($scope['error'] ?? 'unavailable', $status);
    $mode = $scope['mode'];
    $generation = $request->generation ?? null;
    if (!is_string($generation) || preg_match('/\A[a-f0-9]{16}\z/', $generation) !== 1) {
        throw new ApiError('generation_expired', 409);
    }
    $row = $api->row('SELECT retired FROM js_generations WHERE id=? AND id IN (SELECT generation FROM widget_protocol_v9) AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?', $generation, $api->now);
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
        $api->statement('INSERT INTO challenge_scope_v9 VALUES(?,?,?,?,?,?,?)', $id, $scope['site_key'], $scope['purpose'], $scope['origin'], $scope['audience'], $scope['flow'], $api->now+180);
        return ['id' => $id, 'key' => base64_encode($key), 'mode' => $mode] + $api->issueGate($id, $env, $limit, $scope['pressure']);
    } catch (Throwable $error) {
        $api->statement('DELETE FROM challenges WHERE id=?', $id);
        $api->statement('DELETE FROM challenge_scope_v9 WHERE id=?', $id);
        throw $error;
    }
});
