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
        if (!$api->statement('INSERT INTO scoped_tokens SELECT ?,site_key,purpose,origin,audience,?,? FROM challenge_scope WHERE id=? AND expires>? AND EXISTS (SELECT 1 FROM challenge_timing WHERE challenge_timing.id=challenge_scope.id AND CAST((julianday()-2440587.5)*86400000 AS INTEGER)-shown_ms>=180)', hash('sha256',$token),$row['mode'],$api->now+120,$id,$api->now)->rowCount()) throw new ApiError('challenge_unavailable',409);
        $api->statement('UPDATE js_generations SET successes=successes+1 WHERE id=?', substr($id, 0, 16));
        $api->recordReputation($gate, -2);
        $api->db->commit();
    } catch (Throwable $error) {
        $api->db->rollBack();
        throw $error;
    }
    return ['token' => $token];
});
