<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';
require_once __DIR__ . '/../../src/Boards.php';

Api::serve('puzzle', static function (Api $api, object $request, string $id): array {
    $row = $api->row('SELECT mode,key FROM challenges WHERE id=? AND expires>? AND answer IS NULL', $id, $api->now);
    if (!$row || !in_array($row['mode'], Api::protocol()['modes'], true)) throw new ApiError('challenge_unavailable', 409);
    $settings = $api->row('SELECT fp_limit,scatter FROM runtime_policy');
    if (($request->phase ?? '') === 'honey') {
        $env = $request->environment ?? null;
        $fingerprint = $request->fingerprint ?? null;
        if (!$env instanceof stdClass || count(get_object_vars($env)) !== count(Api::protocol()['environment_probes']) || !Api::isId($fingerprint)) {
            throw new ApiError('invalid_client_data', 400);
        }
        foreach (Api::protocol()['environment_probes'] as $name) {
            if (!is_bool($env->$name ?? null)) throw new ApiError('invalid_client_data', 400);
        }
        $weight = 1 + 3 * (int)$env->webdriver + (int)(!$env->storage && !$env->worker) + (int)(!$env->canvas && !$env->webgl);
        return $api->handshake($id, $row['key'], $request, $weight, (int)$settings['fp_limit']);
    }
    $gate = $api->gate($id, $request);
    $nonce = $request->nonce ?? null;
    if (!is_string($nonce) || preg_match('/\A[0-9a-f]{8}\z/', $nonce) !== 1 ||
        (hexdec(substr(hash('sha256', "dino-pow|$id|{$gate['salt']}|$nonce"), 0, 4)) >> (16 - (int)$gate['difficulty'])) !== 0) {
        $api->recordReputation($gate, 3);
        throw new ApiError('invalid_proof', 400);
    }
    $background = $row['mode'] === 'click' ? false : $api->row('SELECT rgb FROM backgrounds ORDER BY random() LIMIT 1');
    [$board, $answer] = Boards::make($row['mode'], $background['rgb'] ?? '', (int)$settings['scatter']);
    $changed = $api->statement('UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL',
        json_encode($answer, JSON_THROW_ON_ERROR), $id, $api->now);
    if (!$changed->rowCount()) throw new ApiError('challenge_unavailable', 409);
    return ['mode' => $row['mode']] + (array)$board;
});
