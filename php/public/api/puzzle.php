<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';
require_once __DIR__ . '/../../src/Boards.php';

Api::serve('puzzle', static function (Api $api, object $request, string $id): array {
    $row = $api->row('SELECT mode,key FROM challenges WHERE id=? AND expires>? AND answer IS NULL', $id, $api->now);
    if (!$row || !in_array($row['mode'], Api::protocol()['modes'], true)) throw new ApiError('challenge_unavailable', 409);
    $settings = $api->row('SELECT fp_limit,scatter FROM runtime_policy');
    $gate = $api->gate($id, $request);
    $nonce = $request->nonce ?? null;
    if (!$api->verifyWork($gate, $nonce)) {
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
