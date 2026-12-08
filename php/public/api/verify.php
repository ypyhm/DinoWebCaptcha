<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';
require_once __DIR__ . '/../../src/Boards.php';

Api::serve('verify', static function (Api $api, object $request, string $id): array {
    $gate = $api->gate($id, $request);
    $row = $api->row('DELETE FROM challenges WHERE id=? AND expires>? AND answer IS NOT NULL RETURNING mode,answer', $id, $api->now);
    if (!$row) throw new ApiError('challenge_unavailable', 409);
    if (!in_array($row['mode'], Api::protocol()['modes'], true) || !Boards::matches($row['mode'], json_decode($row['answer'], true), $request->answer ?? null)) {
        $api->recordReputation($gate, 1);
        throw new ApiError('incorrect_answer', 400);
    }
    $token = bin2hex(random_bytes(32));
    $api->db->beginTransaction();
    try {
        $api->statement('INSERT INTO tokens VALUES(?,?)', hash('sha256', $token), $api->now + 120);
        $api->statement('UPDATE js_generations SET successes=successes+1 WHERE id=?', substr($id, 0, 16));
        $api->recordReputation($gate, -2);
        $api->db->commit();
    } catch (Throwable $error) {
        $api->db->rollBack();
        throw $error;
    }
    return ['token' => $token];
});
