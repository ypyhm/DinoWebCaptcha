<?php
declare(strict_types=1);

final class ApiError extends RuntimeException
{
    public function __construct(string $message, int $status, public readonly int $retry = 0)
    {
        parent::__construct($message, $status);
    }
}

final class Api
{
    public const VERSION = 9;
    public readonly PDO $db;
    public readonly int $now;
    public string $ip = '';
    public int $ipLimit;
    public int $retiredWeight;
    private readonly string $secret;

    public function sourceSubject(): string
    {
        return hash('sha256', $this->secret . '|reputation|source|' . $this->ip);
    }
    private ?Closure $wrap = null;

    public function __construct()
    {
        $this->now = time();
        $this->secret = getenv('DINO_SECRET') ?: '';
        if (strlen($this->secret) < 32) throw new RuntimeException('DINO_SECRET must contain at least 32 bytes.');
        $path = self::databasePath();
        $directory = dirname($path);
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new RuntimeException('Could not create database directory.');
        }
        $this->db = new PDO('sqlite:' . $path, options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        $this->db->exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;');
        $this->db->exec(file_get_contents(dirname(__DIR__, 2) . '/shared/schema.sql'));
    }

    public static function databasePath(): string
    {
        return getenv('DINO_DB') ?: dirname(__DIR__, 2) . '/var/php.sqlite';
    }

    public function statement(string $sql, mixed ...$params): PDOStatement
    {
        $statement = $this->db->prepare($sql);
        foreach ($params as $index => $value) {
            $statement->bindValue($index + 1, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }
        $statement->execute();
        return $statement;
    }

    public function row(string $sql, mixed ...$params): array|false
    {
        $statement = $this->statement($sql, ...$params);
        $row = $statement->fetch();
        $statement->closeCursor();
        return $row;
    }

    public function limit(string $value, int $maximum, int $weight = 1): void
    {
        if ($weight === 0) return;
        $minute = intdiv($this->now, 60);
        $expiry = ($minute + 1) * 60;
        $bucket = hash('sha256', $this->secret . '|' . $value . '|' . $minute);
        $row = $this->row('INSERT INTO limits VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+excluded.hits RETURNING hits', $bucket, $expiry, $weight);
        if ($row['hits'] > $maximum) throw new ApiError('rate_limited', 429, $expiry - $this->now);
    }

    public static function resourceAddress(): string
    {
        $peer = self::canonicalIp($_SERVER['REMOTE_ADDR'] ?? '');
        $forwarded = self::canonicalIp($_SERVER['HTTP_X_REAL_IP'] ?? '');
        return $peer !== '' && $peer === self::canonicalIp(getenv('DINO_TRUSTED_PROXY') ?: '') && $forwarded !== ''
            ? $forwarded : $peer;
    }

    private static function canonicalIp(string $value): string
    {
        $packed = filter_var($value, FILTER_VALIDATE_IP) ? inet_pton($value) : false;
        if ($packed === false) return '';
        if (strlen($packed) === 4) return inet_ntop($packed);
        $hex = bin2hex($packed);
        if (str_starts_with($hex, '00000000000000000000ffff')) return inet_ntop(substr($packed, 12));
        return implode(':', str_split($hex, 4));
    }

    private static function fingerprintWire(mixed $value): string
    {
        return match (true) {
            $value === null => 'n',
            is_array($value) => '[' . implode(',', array_map(self::fingerprintWire(...), $value)) . ']',
            is_string($value) => 's' . base64_encode($value),
            is_bool($value) => $value ? 't' : 'f',
            default => 'd' . bin2hex(pack('E', $value == 0 ? 0.0 : (float)$value)),
        };
    }

    private function clientRisk(bool $enqueue): void
    {
        $peer = self::canonicalIp($_SERVER['REMOTE_ADDR'] ?? '');
        $trusted = $peer !== '' && $peer === self::canonicalIp(getenv('DINO_TRUSTED_PROXY') ?: '');
        $this->ip = self::resourceAddress();
        $country = $trusted ? ($_SERVER['HTTP_X_DINO_COUNTRY'] ?? '') : '';
        if ($country === 'XX' || preg_match('/\A[A-Z]{2}\z/', $country) !== 1) $country = '';
        $cfg = $this->row('SELECT * FROM runtime_policy');
        if ($country === '' && $cfg['ipnet']) {
            $hash = hash('sha256', $this->secret . '|geo|' . $this->ip);
            $region = $this->row('SELECT country FROM ip_regions WHERE hash=? AND expires>?', $hash, $this->now);
            $country = $region['country'] ?? '';
            if (!$region && $enqueue) {
                $this->statement('INSERT INTO ip_regions(hash,pending_ip,expires) SELECT ?,?,?
                    WHERE (SELECT count(*) FROM ip_regions WHERE pending_ip IS NOT NULL AND expires>?)<100
                    ON CONFLICT(hash) DO UPDATE SET pending_ip=excluded.pending_ip,country=NULL,expires=excluded.expires WHERE ip_regions.expires<=?',
                    $hash, $this->ip, $this->now + 300, $this->now, $this->now);
            }
        }
        $this->ipLimit = (int)($country !== '' && $country !== 'CN' ? $cfg['outside_limit'] : $cfg['ip_limit']);
        $this->retiredWeight = (int)$cfg['retired_weight'];
    }

    public static function isId(mixed $id): bool
    {
        return is_string($id) && preg_match('/\A[a-f0-9]{64}\z/', $id) === 1;
    }

    public static function protocol(): array
    {
        static $protocol;
        return $protocol ??= json_decode(file_get_contents(dirname(__DIR__, 2) . '/shared/protocol.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    private static function parity(string $data, bool $inverse): string
    {
        $length = strlen($data);
        $half = intdiv($length + 1, 2);
        $out = $data;
        for ($i = 0; $i < $length; $i++) {
            $j = intdiv($i, 2) + ($i % 2) * $half;
            $out[$inverse ? $i : $j] = $data[$inverse ? $j : $i];
        }
        return $out;
    }

    private static function crypt(string $key, string $iv, string $data, string $context, bool $decrypt,
        string $id = '', int $index = 0): string|false
    {
        $profile = 0;
        if ($id !== '') {
            $first = hexdec(substr($id, 0, 2)) & 7;
            $other = hexdec(substr($id, 2, 2)) % 7;
            $profile = $index === 0 ? $first : $other + (int)($other >= $first);
            $config = hexdec(substr($id, 4 + 2 * $index, 2)) % 6;
            $context .= "|$index|$profile|$config";
            $digest = ['sha256', 'sha384', 'sha512'][$config % 3];
            $key = hash_hmac($digest, "suite|$profile|$context", $key, true);
            if ($config >= 3) $key = hash_hmac($digest, 'expand|' . $context, $key, true);
            $key = substr(hash_hmac($profile & 2 ? 'sha512' : 'sha256', $context, $key, true), 0, $profile & 1 ? 32 : 16);
        }
        $algorithm = 'aes-' . (strlen($key) * 8) . '-gcm';
        if ($decrypt) {
            if (strlen($iv) !== 12 || strlen($data) <= 16) return false;
            if ($profile & 4) $data = self::parity($data, true);
            return openssl_decrypt(substr($data, 0, -16), $algorithm, $key, OPENSSL_RAW_DATA, $iv, substr($data, -16), $context);
        }
        $tag = '';
        $sealed = openssl_encrypt($data, $algorithm, $key, OPENSSL_RAW_DATA, $iv, $tag, $context);
        if ($sealed === false) return false;
        return $profile & 4 ? self::parity($sealed . $tag, false) : $sealed . $tag;
    }

    public static function clientItems(string $id, string $key, mixed $items): object
    {
        $names = [...self::protocol()['environment_probes'], ...self::protocol()['fingerprint_fields']];
        if (!$items instanceof stdClass || count(get_object_vars($items)) !== count($names)) throw new ApiError('invalid_client_data', 400);
        $env = new stdClass();
        foreach ($names as $name) {
            $value = $items->$name ?? null;
            $packet = is_string($value) && strlen($value) <= 512 ? base64_decode($value, true) : false;
            if ($packet === false || strlen($packet) <= 28) throw new ApiError('invalid_client_data', 400);
            $clear = self::crypt($key, substr($packet, 0, 12), substr($packet, 12), "dino-v9|environment|$id|$name", true, $id);
            if ($clear === false) throw new ApiError('invalid_client_data', 400);
            $env->$name = json_decode($clear);
            $scalar = static fn($item) => $item === null || (is_scalar($item) && (!is_float($item) || is_finite($item)));
            $valid = in_array($name, self::protocol()['environment_probes'], true)
                ? is_bool($env->$name)
                : ($scalar($env->$name) || (is_array($env->$name) && count($env->$name) <= 8 && count(array_filter($env->$name, $scalar)) === count($env->$name)));
            if (json_last_error() !== JSON_ERROR_NONE || !$valid) throw new ApiError('invalid_client_data', 400);
        }
        return $env;
    }

    private function open(string $stage, object $input): array
    {
        $id = $stage === 'token' ? '' : ($input->id ?? null);
        if ($stage === 'init') {
            $id = $input->generation ?? null;
            if (!is_string($id) || preg_match('/\A[0-9a-f]{16}\z/', $id) !== 1) throw new ApiError('generation_expired', 409);
            $row = $this->row('SELECT private_key FROM js_transport_keys_v8 WHERE generation=?', $id);
            if (!$row) throw new ApiError('generation_expired', 409);
            $client = $input->client ?? null;
            $der = is_string($client) && strlen($client) <= 256 ? base64_decode($client, true) : false;
            $peer = $der === false ? false : openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" .
                chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----");
            $details = $peer === false ? false : openssl_pkey_get_details($peer);
            $key = ($details['ec']['curve_name'] ?? '') === 'prime256v1' ? openssl_pkey_derive($peer, $row['private_key'], 32) : false;
            if ($key === false) throw new ApiError('invalid_envelope', 400);
        } elseif ($stage === 'token') {
            $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
            $authHash = hash('sha256', $auth);
            if (!preg_match('/\ABearer dino_app_[a-f0-9]{64}\z/', $auth) ||
                !$this->row('SELECT 1 FROM captcha_app_credentials WHERE auth_hash=?', $authHash)) throw new ApiError('unauthorized', 401);
            $key = hash('sha256', 'dino-token-v1|' . substr($auth, 7), true);
        } else {
            if (!self::isId($id)) throw new ApiError('invalid_id', 400);
            $row = $this->row('SELECT key FROM challenges WHERE id=? AND expires>? AND substr(id,1,16) IN (SELECT generation FROM widget_protocol_v9)', $id, $this->now);
            if (!$row) throw new ApiError('challenge_unavailable', 409);
            $key = $row['key'];
        }
        $requestIv = $input->iv ?? null;
        $data = $input->data ?? null;
        $iv = is_string($requestIv) ? base64_decode($requestIv, true) : false;
        $ciphertext = is_string($data) && strlen($data) <= 4096 ? base64_decode($data, true) : false;
        if ($iv === false || strlen($iv) !== 12 || base64_encode($iv) !== $requestIv || $ciphertext === false ||
            strlen($ciphertext) <= 16 || base64_encode($ciphertext) !== $data) throw new ApiError('invalid_envelope', 400);
        $context = "dino-v9|$stage|request|$id|";
        $plain = self::crypt($key, $iv, $ciphertext, $context, true, $id, 1);
        if ($id !== '' && $plain !== false) {
            $plain = self::crypt($key, substr($plain, 0, 12), substr($plain, 12), $context, true, $id, 0);
        }
        $request = is_string($plain) ? json_decode($plain, false, 16) : null;
        if (!$request instanceof stdClass) throw new ApiError('invalid_envelope', 400);
        if ($stage === 'init') $request->generation = $id;
        if ($stage === 'token') $request->authenticatedApp = $authHash;
        $this->wrap = static function (array $body) use ($key, $stage, $id, $requestIv): array {
            $iv = random_bytes(12);
            $context = "dino-v9|$stage|response|$id|$requestIv";
            $clear = json_encode($body, JSON_THROW_ON_ERROR);
            if ($id !== '') {
                $inner = random_bytes(12);
                $sealed = self::crypt($key, $inner, $clear, $context, false, $id, 0);
                if ($sealed === false) throw new RuntimeException('Could not encrypt response.');
                $clear = $inner . $sealed;
            }
            $binary = self::crypt($key, $iv, $clear, $context, false, $id, 1);
            if ($binary === false) throw new RuntimeException('Could not encrypt response.');
            return ['v' => self::VERSION, 'iv' => base64_encode($iv), 'data' => base64_encode($binary)];
        };
        return [$id, $request, $key];
    }

    public function verifyWork(array $gate, mixed $nonce): bool
    {
        if (!is_string($nonce) || preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $nonce) !== 1 ||
            (strlen($nonce) === 10 && strcmp($nonce, '4294967295') > 0)) return false;
        [$status, $wire] = self::powRequest('verify', ['salt' => $gate['salt'], 'nonce' => $nonce,
            'work' => 10000 << ((int)$gate['difficulty'] - 10)]);
        $result = $status === 200 ? json_decode($wire, true) : null;
        if (!is_bool($result['valid'] ?? null)) throw new ApiError('unavailable', 503);
        return $result['valid'];
    }

    public static function powRequest(string $path, array $query): array
    {
        $port = (int)(getenv('DINO_POW_PORT') ?: 8787);
        $url = "http://127.0.0.1:$port/$path?" . http_build_query($query);
        $context = stream_context_create(['http' => ['timeout' => $path === 'loader' ? 50 : 5, 'ignore_errors' => true, 'follow_location' => 0]]);
        $wire = @file_get_contents($url, false, $context, 0, 400000);
        if ($wire === false || !preg_match('/^HTTP\/1\.[01] (\d{3}) /', $http_response_header[0] ?? '', $match)) {
            throw new ApiError('unavailable', 503);
        }
        return [(int)$match[1], $wire];
    }

    public function weighBehavior(mixed $signals, string $id, string $mode, array $gate): bool
    {
        static $risk = null, $record = null, $burst = null, $claim = null, $learn = null, $motionLearn = null;
        $risk ??= file_get_contents(dirname(__DIR__, 2) . '/shared/behavior-risk.sql');
        $record ??= file_get_contents(dirname(__DIR__, 2) . '/shared/behavior-record.sql');
        $burst ??= file_get_contents(dirname(__DIR__, 2) . '/shared/behavior-burst.sql');
        $result = $this->row($risk, $id, json_encode($signals) ?: '{}', $this->sourceSubject(), $this->now, $mode);
        if ((int)$result['fast']) $this->statement($burst, $gate['device'], (intdiv($this->now, 20) + 1) * 20);
        if ((int)$result['assessed']) {
            $this->statement($record, intdiv($this->now, 86400), (int)($result['score'] > 0), (int)$result['retry']);
        }
        if ((int)$result['penalty']) $this->recordReputation($gate, (int)$result['penalty']);
        if ((int)$result['train']) {
            $claim ??= file_get_contents(dirname(__DIR__, 2) . '/shared/behavior-claim.sql');
            if ($this->statement($claim, $id, $mode, $signals->input, $this->now)->rowCount()) {
                $learn ??= file_get_contents(dirname(__DIR__, 2) . '/shared/behavior-learn.sql');
                $this->statement($learn, $id, $mode, $signals->input, $signals->elapsed, $signals->first_ms, $this->now);
                if ($result['motion_sample'] !== '{}') {
                    $motionLearn ??= file_get_contents(dirname(__DIR__, 2) . '/shared/behavior-motion-learn.sql');
                    $this->statement($motionLearn, $id, $mode, $result['motion_sample'], $this->now);
                }
            }
        }
        return (int)$result['retry'] === 1;
    }

    public function recordReputation(array $gate, int $amount): void
    {
        $this->statement('INSERT INTO reputation(subject,score,expires) VALUES(?1,max(0,?3),?4+1200),(?2,max(0,?3),?4+1200) ON CONFLICT(subject) DO UPDATE SET score=max(0,min(16,CASE WHEN reputation.expires>?4 THEN reputation.score+?3 ELSE ?3 END)),expires=CASE WHEN ?3>0 THEN excluded.expires ELSE reputation.expires END',
            $gate['source'], $gate['device'], $amount, $this->now);
    }

    public function gate(string $id, object $request): array
    {
        $gate = $this->row('SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?', $id, $this->now);
        if (!$gate) throw new ApiError('challenge_unavailable', 409);
        if (!is_string($request->mark ?? null) || !hash_equals($gate['mark'], $request->mark)) {
            $this->recordReputation($gate, 2);
            throw new ApiError('invalid_session_proof', 400);
        }
        return $gate;
    }

    public function issueGate(string $id, object $env, int $limit, int $pressure): array
    {
        if ($env->webdriver || !$env->canvas) throw new ApiError('browser_environment_rejected', 403);
        $wasm = $env->wasm;
        if (!$wasm && !$this->row('SELECT sha256_compat FROM pow_compatibility WHERE id=1')['sha256_compat']) {
            throw new ApiError('browser_update_required', 403);
        }
        if ($this->row('SELECT id FROM hashwx_gates WHERE id=? AND expires>?', $id, $this->now)) {
            throw new ApiError('challenge_unavailable', 409);
        }
        $parts = array_map(static fn($name) => $env->$name, self::protocol()['fingerprint_fields']);
        $fingerprint = hash('sha256', self::fingerprintWire($parts));
        $weight = 1 + (int)(!$env->storage && !$env->worker);
        $this->limit('fp|' . $fingerprint, $limit, $weight);
        $source = $this->sourceSubject();
        $device = hash('sha256', $this->secret . '|reputation|device|' . $fingerprint);
        $score = (int)$this->row('SELECT coalesce(sum(score),0) AS total FROM reputation WHERE subject IN (?,?) AND expires>?', $source, $device, $this->now)['total'];
        $difficulty = min(14, max($wasm ? 10 : 12, 10 + intdiv($score, 4) + $pressure));
        $mark = bin2hex(random_bytes(16));
        $salt = ($wasm ? '' : 's') . bin2hex(random_bytes(32));
        $changed = $this->statement('INSERT INTO hashwx_gates SELECT ?,?,?,?,?,?,expires FROM challenges WHERE id=? AND expires>? AND answer IS NULL ON CONFLICT(id) DO NOTHING',
            $id, $mark, $salt, $difficulty, $source, $device, $id, $this->now)->rowCount();
        if (!$changed) throw new ApiError('challenge_unavailable', 409);
        return compact('mark', 'salt') + ['work' => 10000 << ($difficulty - 10)];
    }

    public static function serve(string $stage, callable $handler): void
    {
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: no-store');
        $api = null;
        $status = 200;
        try {
            if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
                header('Allow: POST');
                throw new ApiError('method_not_allowed', 405);
            }
            $body = file_get_contents('php://input', false, null, 0, 16385);
            if (strlen($body) > 16384) throw new ApiError('body_too_large', 413);
            $input = json_decode($body, false, 16);
            if (!$input instanceof stdClass || ($input->v ?? null) !== self::VERSION) {
                throw new ApiError(json_last_error() === JSON_ERROR_NONE ? 'invalid_request' : 'invalid_json', 400);
            }
            $api = new self();
            if ($stage !== 'token') {
                $api->clientRisk($stage === 'init');
                $api->limit('ip|' . $api->ip, $api->ipLimit);
                $stageLimit = $stage === 'init' ? intdiv($api->ipLimit + 1, 2) : 24;
                $api->limit($stage . '|' . $api->ip, min($api->ipLimit, $stageLimit));
            }
            foreach (['challenges', 'tokens', 'limits', 'hashwx_gates', 'reputation','challenge_scope_v9','scoped_tokens_v9','challenge_timing','behavior_bursts','behavior_training_claims'] as $table) {
                $api->statement("DELETE FROM $table WHERE expires<=?", $api->now);
            }
            $api->statement('DELETE FROM behavior_motion_models WHERE expires<=coalesce((SELECT frozen_at FROM behavior_model_settings WHERE id=1),?)', $api->now);
            [$id, $clear, $transportKey] = $api->open($stage, $input);
            if ($stage !== 'token') {
                $api->statement('DELETE FROM request_load WHERE second<=?', $api->now-6);
                $api->statement('INSERT INTO request_load VALUES(?,1) ON CONFLICT(second) DO UPDATE SET requests=requests+1', $api->now);
            }
            if ($stage === 'puzzle' || $stage === 'verify') {
                $mark = is_string($clear->mark ?? null) ? $clear->mark : '';
                $gate = $api->row('SELECT source FROM hashwx_gates WHERE id=? AND mark=? AND expires>?', $id, $mark, $api->now);
                $source = hash('sha256', $api->secret . '|reputation|source|' . $api->ip);
                $api->limit('session|' . $id, 12, $gate && !hash_equals($gate['source'], $source) ? 3 : 1);
            }
            $result = $handler($api, $clear, $id, $transportKey);
        } catch (ApiError $error) {
            $status = $error->getCode();
            if ($error->retry > 0) header('Retry-After: ' . $error->retry);
            $result = ['error' => $error->getMessage()];
        } catch (Throwable $error) {
            error_log(get_class($error));
            $status = 503;
            $result = ['error' => 'unavailable'];
        }
        if ($api?->wrap !== null) $result = ($api->wrap)($result);
        http_response_code($status);
        echo json_encode($result, JSON_THROW_ON_ERROR);
    }
}
