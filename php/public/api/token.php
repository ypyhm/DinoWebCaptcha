<?php
declare(strict_types=1);
require_once __DIR__ . '/../../src/Api.php';

Api::serve('token', static function (Api $api, object $request): array {
    $token = $request->token ?? null;
    if (!Api::isId($token)) throw new ApiError('invalid_token',400);
    $claims = [];
    foreach (['mode','origin','audience','purpose','site_key','flow'] as $name) {
        if (property_exists($request,$name) && (!is_string($request->$name) || $request->$name === '')) throw new ApiError('invalid_claims',400);
        $claims[] = $request->$name ?? '';
    }
    $claims[] = $request->authenticatedApp;
    $scope = $api->row("DELETE FROM scoped_tokens_v9 WHERE hash=? AND expires>? AND mode=coalesce(nullif(?,''),mode) AND origin=coalesce(nullif(?,''),origin) AND audience=coalesce(nullif(?,''),audience) AND purpose=coalesce(nullif(?,''),purpose) AND site_key=coalesce(nullif(?,''),site_key) AND flow=? AND (SELECT auth_hash FROM captcha_app_credentials WHERE site_key=scoped_tokens_v9.site_key)=? RETURNING mode,origin,audience,purpose,site_key,flow", hash('sha256',$token),$api->now,...$claims);
    if (!$scope) throw new ApiError('invalid_token',400);
    return ['valid' => true] + $scope;
});
