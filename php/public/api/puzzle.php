<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';

Api::serve('puzzle', static function (Api $api, object $request, string $id): array {
    $row = $api->row('SELECT mode FROM challenges WHERE id=? AND expires>? AND answer IS NULL', $id, $api->now);
    if (!$row || !in_array($row['mode'], Api::protocol()['modes'], true)) throw new ApiError('challenge_unavailable', 409);
    $gate = $api->gate($id, $request);
    $nonce = $request->nonce ?? null;
    if (!$api->verifyWork($gate, $nonce)) {
        $api->recordReputation($gate, 3);
        throw new ApiError('invalid_proof', 400);
    }
    [$status,$wire] = Api::powRequest('board', ['mode'=>$row['mode'], 'challenge'=>$id, 'scale'=>($request->pixel_ratio ?? null) === 2 ? '2' : '1']);
    if ($status !== 200) throw new ApiError('unavailable',503);
    $prepared = json_decode($wire,true,flags:JSON_THROW_ON_ERROR);
    $board = $prepared['board'];
    $answer = $prepared['answer'];
    $changed = $api->statement('UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL',
        json_encode($answer, JSON_THROW_ON_ERROR), $id, $api->now);
    if (!$changed->rowCount()) throw new ApiError('challenge_unavailable', 409);
    return ['mode' => $row['mode']] + (array)$board;
});
