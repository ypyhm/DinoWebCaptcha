<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';

Api::serve('token', static function (Api $api, object $request): array {
    $token = $request->token ?? null;
    if (!Api::isId($token) ||
        !$api->row('DELETE FROM tokens WHERE hash=? AND expires>? RETURNING hash', hash('sha256', $token), $api->now)) {
        throw new ApiError('invalid_token', 400);
    }
    return ['valid' => true];
});
