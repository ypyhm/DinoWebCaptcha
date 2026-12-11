import { createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, mkdirSync } from 'node:fs';
import widgetDelivery from '../web/delivery.cjs';
import hashwx from '../web/hashwx.cjs';
import sites from '../web/site-policy.cjs';
import riskIdentity from '../web/risk-identity.cjs';
import widgetLoader from '../web/loader.cjs';
import publicSite from '../web/public-demo.cjs';
import backgrounds from '../web/backgrounds.cjs';
import { createServer } from 'node:http';
import { resolve, dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { makeBoard, matches } from './boards.mjs';

const secret = process.env.DINO_SECRET ?? '';
if (Buffer.byteLength(secret) < 32) throw new Error('DINO_SECRET must contain at least 32 bytes');
const config = JSON.parse(readFileSync(new URL('../shared/protocol.json', import.meta.url)));
const path = resolve(process.env.DINO_DB ?? 'var/node.sqlite');
mkdirSync(dirname(path), {recursive: true, mode: 0o700});
const db = new DatabaseSync(path);
db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;');
db.exec(readFileSync(new URL('../shared/schema.sql', import.meta.url), 'utf8'));
const query = (sql, ...args) => db.prepare(sql).get(...args);
const run = (sql, ...args) => db.prepare(sql).run(...args);
const sha = value => createHash('sha256').update(value).digest();
const fail = (status, message) => Object.assign(new Error(message), {status});
const tokenPattern = /^[a-f0-9]{64}$/;
function sessionId(data) {
    if (typeof data.id !== 'string' || !tokenPattern.test(data.id)) throw fail(400, 'invalid_id');
    return data.id;
}
function bytes(value) {
    if (typeof value !== 'string' || value.length > 4096 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw fail(400, 'invalid_environment');
    return Buffer.from(value, 'base64');
}
const aad = (stage, direction, id, nonce = '') => Buffer.from(`dino-v9|${stage}|${direction}|${id}|${nonce}`);
function parity(data, inverse) {
    const output = Buffer.alloc(data.length);
    const half = Math.ceil(data.length / 2);
    for (let i = 0; i < data.length; i++) {
        const j = (i >> 1) + (i % 2) * half;
        output[inverse ? i : j] = data[inverse ? j : i];
    }
    return output;
}
function layer(key, id, index, context, iv, data, decrypt) {
    const first = parseInt(id.slice(0, 2), 16) & 7;
    const other = parseInt(id.slice(2, 4), 16) % 7;
    const profile = index === 0 ? first : other + Number(other >= first);
    const config = parseInt(id.slice(4 + 2 * index, 6 + 2 * index), 16) % 6;
    const associated = Buffer.concat([context, Buffer.from(`|${index}|${profile}|${config}`)]);
    const digest = ['sha256', 'sha384', 'sha512'][config % 3];
    const intermediate = createHmac(digest, key).update('suite|' + profile + '|').update(associated).digest();
    const root = config < 3 ? intermediate : createHmac(digest, intermediate).update('expand|').update(associated).digest();
    const length = profile & 1 ? 32 : 16;
    const material = createHmac(profile & 2 ? 'sha512' : 'sha256', root).update(associated).digest().subarray(0, length);
    return crypt(material, associated, iv, data, decrypt, Boolean(profile & 4));
}
function crypt(key, associated, iv, data, decrypt, shuffle = false) {
    const algorithm = `aes-${key.length * 8}-gcm`;
    if (decrypt) {
        if (data.length <= 16 || iv.length !== 12) throw Error();
        if (shuffle) data = parity(data, true);
        const cipher = createDecipheriv(algorithm, key, iv);
        cipher.setAAD(associated);
        cipher.setAuthTag(data.subarray(-16));
        return Buffer.concat([cipher.update(data.subarray(0, -16)), cipher.final()]);
    }
    const cipher = createCipheriv(algorithm, key, iv);
    cipher.setAAD(associated);
    const result = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
    return shuffle ? parity(result, false) : result;
}
function open(stage, id, key, envelope) {
    try {
        const iv = bytes(envelope.iv);
        const cipher = bytes(envelope.data);
        const context = aad(stage, 'request', id);
        const packed = id ? layer(key, id, 1, context, iv, cipher, true) : crypt(key, context, iv, cipher, true);
        const clear = id ? layer(key, id, 0, context, packed.subarray(0, 12), packed.subarray(12), true) : packed;
        const data = JSON.parse(clear);
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw Error();
        return data;
    } catch {
        throw fail(400, 'invalid_envelope');
    }
}
function seal(stage, id, key, requestIv, data) {
    const iv = randomBytes(12);
    const context = aad(stage, 'response', id, requestIv);
    const clear = Buffer.from(JSON.stringify(data));
    let body;
    if (id) {
        const inner = randomBytes(12);
        body = layer(key, id, 1, context, iv, Buffer.concat([inner, layer(key, id, 0, context, inner, clear, false)]), false);
    } else body = crypt(key, context, iv, clear, false);
    return {v: config.version, iv: iv.toString('base64'), data: body.toString('base64')};
}
function protectedRequest(stage, input, now, request) {
    if (stage === 'init') {
        const id = input.generation;
        if (typeof id !== 'string' || !/^[0-9a-f]{16}$/.test(id)) throw fail(409, 'generation_expired');
        const row = query('SELECT private_key FROM js_transport_keys_v8 WHERE generation=?', id);
        if (!row) throw fail(409, 'generation_expired');
        let key;
        try {
            const publicKey = createPublicKey({key: bytes(input.client), format: 'der', type: 'spki'});
            if (publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw Error();
            key = diffieHellman({privateKey: createPrivateKey(row.private_key), publicKey});
        } catch {
            throw fail(400, 'invalid_envelope');
        }
        const data = {...open(stage, id, key, input), generation: id};
        return {id, key, data, wrap: result => seal(stage, id, key, input.iv, result)};
    }
    const id = stage === 'token' ? '' : sessionId(input);
    if (stage === 'token') {
        const auth = request.headers.authorization ?? '';
        const hash = sha(auth);
        const credential = hash.toString('hex');
        if (!/^Bearer dino_app_[a-f0-9]{64}$/.test(auth) ||
            !query('SELECT 1 FROM captcha_app_credentials WHERE auth_hash=?', credential)) throw fail(401, 'unauthorized');
        const key = sha('dino-token-v1|' + auth.slice(7));
        const data = open(stage, id, key, input);
        data.authenticatedApp = credential;
        return {id, data, wrap: result => seal(stage, id, key, input.iv, result)};
    }
    const key = query('SELECT key FROM challenges WHERE id=? AND expires>? AND substr(id,1,16) IN (SELECT generation FROM widget_protocol_v9)', id, now)?.key;
    if (!key) throw fail(409, 'challenge_unavailable');
    const data = open(stage, id, key, input);
    return {id, data, wrap: result => seal(stage, id, key, input.iv, result)};
}

function initialize(data, now, ip, transportKey) {
    const scope = sites.sitePolicy(db, data, sha(secret + '|reputation|source|' + ip.address).toString('hex'));
    const generation = typeof data.generation === 'string' && /^[a-f0-9]{16}$/.test(data.generation) ?
        query('SELECT id,retired FROM js_generations WHERE id=? AND id IN (SELECT generation FROM widget_protocol_v9) AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?', data.generation, now) : null;
    if (!generation) throw fail(409, 'generation_expired');
    if (generation.retired !== null) consumeLimit('ip|' + ip.address, now, ip.maximum, ip.retiredWeight);
    const id = generation.id + randomBytes(24).toString('hex');
    const key = randomBytes(32);
    run('INSERT INTO challenges(id, mode, key, expires) VALUES(?,?,?,?)', id, scope.mode, key, now + 180);
    try {
        const settings = query('SELECT fp_limit FROM runtime_policy');
        run('INSERT INTO challenge_scope_v9 VALUES(?,?,?,?,?,?,?)', id, scope.site_key, scope.purpose, scope.origin, scope.audience, scope.flow, now + 180);
        const gate = issueGate(data, transportKey, generation.id, id, ip.address, now, settings.fp_limit, scope.pressure);
        return {id, key: key.toString('base64'), mode: scope.mode, ...gate};
    } catch (error) {
        run('DELETE FROM challenges WHERE id=?', id);
        run('DELETE FROM challenge_scope_v9 WHERE id=?',id);
        throw error;
    }
}
function recordReputation({source, device}, amount, now) {
    run('INSERT INTO reputation(subject,score,expires) VALUES(?1,max(0,?3),?4+1200),(?2,max(0,?3),?4+1200) ON CONFLICT(subject) DO UPDATE SET score=max(0,min(16,CASE WHEN reputation.expires>?4 THEN reputation.score+?3 ELSE ?3 END)),expires=CASE WHEN ?3>0 THEN excluded.expires ELSE reputation.expires END', source, device, amount, now);
}

function issuePuzzle(data, now, id, ip) {
    const row = query('SELECT mode,key FROM challenges WHERE id=? AND expires>? AND answer IS NULL', id, now);
    if (!row || !config.modes.includes(row.mode)) throw fail(409, 'challenge_unavailable');
    const settings = query('SELECT scatter,mode AS behavior_mode FROM runtime_policy CROSS JOIN behavior_policy');
    const gate = requireGate(data, id, now);
    const nonce = data.nonce;
    if (!hashwx.verify(gate.salt, nonce, 10000 * 2 ** (gate.difficulty - 10))) {
        recordReputation(gate, 3, now);
        throw fail(400, 'invalid_proof');
    }
    const rgb = backgrounds.backgroundFor(db, id, row.mode);
    const [board, answer] = makeBoard(row.mode, rgb, settings.scatter, data.pixel_ratio === 2 ? 2 : 1);
    const changed = run('UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL', JSON.stringify(answer), id, now);
    if (!changed.changes) throw fail(409, 'challenge_unavailable');
    return {mode: row.mode, ...board, behavior_enabled: settings.behavior_mode !== 0};
}

function validFingerprintValue(value) {
    const scalar = item => item === null || typeof item === 'boolean' || typeof item === 'string' || Number.isFinite(item);
    return scalar(value) || (Array.isArray(value) && value.length <= 8 && value.every(scalar));
}

function issueGate(data, key, generation, id, address, now, limit, pressure) {
    const names = [...config.environment_probes, ...config.fingerprint_fields];
    const items = data.items;
    let environment;
    try {
        if (!items || Object.keys(items).length !== names.length) throw Error();
        environment = Object.fromEntries(names.map(name => {
            if (!Object.hasOwn(items, name) || typeof items[name] !== 'string' || items[name].length > 512) throw Error();
            const packet = bytes(items[name]);
            const context = Buffer.from('dino-v9|environment|' + generation + '|' + name);
            return [name, JSON.parse(layer(key, id, 0, context, packet.subarray(0, 12), packet.subarray(12), true))];
        }));
        if (!config.environment_probes.every(name => typeof environment[name] === 'boolean') ||
            !config.fingerprint_fields.every(name => validFingerprintValue(environment[name]))) throw Error();
    } catch {
        throw fail(400, 'invalid_client_data');
    }
    if (environment.webdriver || !environment.canvas) throw fail(403, 'browser_environment_rejected');
    const fingerprint = sha(riskIdentity.fingerprintWire(config.fingerprint_fields.map(name => environment[name]))).toString('hex');
    if (!environment.wasm && !query('SELECT sha256_compat FROM pow_compatibility WHERE id=1').sha256_compat) {
        throw fail(403, 'browser_update_required');
    }
    const weight = 1 + Number(!environment.storage && !environment.worker);
    const source = sha(secret + '|reputation|source|' + address).toString('hex');
    const device = sha(secret + '|reputation|device|' + fingerprint).toString('hex');
    if (query('SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?', id, now)) throw fail(409, 'challenge_unavailable');
    consumeLimit('fp|' + fingerprint, now, limit, weight);
    const {total} = query('SELECT coalesce(sum(score),0) AS total FROM reputation WHERE subject IN (?,?) AND expires>?', source, device, now);
    const difficulty = Math.min(14, Math.max(environment.wasm ? 10 : 12, 10 + Math.floor(total / 4) + pressure));
    const mark = randomBytes(16).toString('hex');
    const salt = (environment.wasm ? '' : 's') + randomBytes(32).toString('hex');
    if (!run('INSERT INTO hashwx_gates SELECT ?,?,?,?,?,?,expires FROM challenges WHERE id=? AND expires>? AND answer IS NULL ON CONFLICT(id) DO NOTHING', id, mark, salt, difficulty, source, device, id, now).changes) {
        throw fail(409, 'challenge_unavailable');
    }
    return {mark, salt, work: 10000 * 2 ** (difficulty - 10)};
}

function requireGate(data, id, now) {
    const gate = query('SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?', id, now);
    if (!gate) throw fail(409, 'challenge_unavailable');
    if (typeof data.mark !== 'string' || !/^[0-9a-f]{32}$/.test(data.mark) ||
        !timingSafeEqual(Buffer.from(data.mark), Buffer.from(gate.mark))) {
        recordReputation(gate, 2, now);
        throw fail(400, 'invalid_session_proof');
    }
    return gate;
}
const behaviorRisk = readFileSync(new URL('../shared/behavior-risk.sql', import.meta.url), 'utf8');
const behaviorBurst = readFileSync(new URL('../shared/behavior-burst.sql', import.meta.url), 'utf8');
const behaviorRecord = readFileSync(new URL('../shared/behavior-record.sql', import.meta.url), 'utf8');

const behaviorClaim = readFileSync(new URL('../shared/behavior-claim.sql', import.meta.url), 'utf8');
const behaviorLearn = readFileSync(new URL('../shared/behavior-learn.sql', import.meta.url), 'utf8');
const behaviorMotionLearn = readFileSync(new URL('../shared/behavior-motion-learn.sql', import.meta.url), 'utf8');

function weighBehavior(data, id, mode, now, ip, gate) {
    const source = sha(secret + '|reputation|source|' + ip.address).toString('hex');
    const result = query(behaviorRisk, id, JSON.stringify(data ?? null), source, now, mode);
    if (result.fast) run(behaviorBurst, gate.device, (Math.floor(now / 20) + 1) * 20);
    if (result.assessed) run(behaviorRecord, Math.floor(now / 86400), Number(result.score > 0), result.retry);
    if (result.penalty) recordReputation(gate, result.penalty, now);
    if (result.train && run(behaviorClaim, id, mode, data.input, now).changes) {
        run(behaviorLearn, id, mode, data.input, data.elapsed, data.first_ms, now);
        if (result.motion_sample !== '{}') run(behaviorMotionLearn, id, mode, result.motion_sample, now);
    }
    return result.retry === 1;
}
function verify(data, now, id, ip) {
    const gate = requireGate(data, id, now);
    const row = query('DELETE FROM challenges WHERE id=? AND expires>? AND answer IS NOT NULL RETURNING mode,answer', id, now);
    if (!row) throw fail(409, 'challenge_unavailable');
    if (!config.modes.includes(row.mode) || !matches(row.mode, JSON.parse(row.answer), data.answer)) {
        recordReputation(gate, 1, now);
        throw fail(400, 'incorrect_answer');
    }
    const token = randomBytes(32).toString('hex');
    let retry;
    db.exec('BEGIN IMMEDIATE');
    try {
        retry = weighBehavior(data.behavior, id, row.mode, now, ip, gate);
        if (!retry) {
            if (!run('INSERT INTO scoped_tokens_v9 SELECT ?,site_key,purpose,origin,audience,?,flow,? FROM challenge_scope_v9 WHERE id=? AND expires>? AND EXISTS (SELECT 1 FROM challenge_timing WHERE challenge_timing.id=challenge_scope_v9.id AND CAST((julianday()-2440587.5)*86400000 AS INTEGER)-shown_ms>=180)', sha(token).toString('hex'), row.mode, now + 120, id, now).changes) throw fail(409,'challenge_unavailable');
            run('UPDATE js_generations SET successes=successes+1 WHERE id=?', id.slice(0, 16));
        }
        db.exec('COMMIT');
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
    if (retry) throw fail(403, 'behavior_retry');
    return {token};
}
function redeem(data, now) {
    if (typeof data.token !== 'string' || !tokenPattern.test(data.token)) throw fail(400, 'invalid_token');
    const keys = ['mode','origin','audience','purpose','site_key','flow'];
    if (keys.some(key => data[key] !== undefined && (typeof data[key] !== 'string' || !data[key]))) throw fail(400,'invalid_claims');
    const scope = query("DELETE FROM scoped_tokens_v9 WHERE hash=? AND expires>? AND mode=coalesce(nullif(?,''),mode) AND origin=coalesce(nullif(?,''),origin) AND audience=coalesce(nullif(?,''),audience) AND purpose=coalesce(nullif(?,''),purpose) AND site_key=coalesce(nullif(?,''),site_key) AND flow=? AND (SELECT auth_hash FROM captcha_app_credentials WHERE site_key=scoped_tokens_v9.site_key)=? RETURNING mode,origin,audience,purpose,site_key,flow", sha(data.token).toString('hex'), now, ...keys.map(key => data[key] ?? ''), data.authenticatedApp);
    if (!scope) throw fail(400,'invalid_token');
    return {valid:true,...scope};
}
const endpoints = new Map([['/api/init', initialize], ['/api/puzzle', issuePuzzle], ['/api/verify', verify], ['/api/token', redeem]]);

function consumeLimit(value, now, maximum, weight = 1) {
    if (!weight) return;
    const minute = Math.floor(now / 60);
    const expiry = (minute + 1) * 60;
    const bucket = sha(secret + '|' + value + '|' + minute).toString('hex');
    const {hits} = query('INSERT INTO limits VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+excluded.hits RETURNING hits', bucket, expiry, weight);
    if (hits > maximum) throw Object.assign(fail(429, 'rate_limited'), {retry: expiry - now});
}

function clientRisk(request, now, lookup) {
    const peer = riskIdentity.canonicalIp(request.socket.remoteAddress ?? '');
    const trusted = peer !== '' && peer === riskIdentity.canonicalIp(process.env.DINO_TRUSTED_PROXY ?? '');
    const forwarded = request.headers['x-real-ip'];
    const address = trusted && typeof forwarded === 'string' ? riskIdentity.canonicalIp(forwarded) || peer : peer;
    let country = trusted ? request.headers['x-dino-country'] : null;
    if (typeof country !== 'string' || !/^[A-Z]{2}$/.test(country) || country === 'XX') country = null;
    const settings = query('SELECT * FROM runtime_policy');
    if (!country && settings.ipnet) {
        const hash = sha(secret + '|geo|' + address).toString('hex');
        const region = query('SELECT country FROM ip_regions WHERE hash=? AND expires>?', hash, now);
        country = region?.country;
        if (!region && lookup) run('INSERT INTO ip_regions(hash,pending_ip,expires) SELECT ?,?,? WHERE (SELECT count(*) FROM ip_regions WHERE pending_ip IS NOT NULL AND expires>?)<100 ON CONFLICT(hash) DO UPDATE SET pending_ip=excluded.pending_ip,country=NULL,expires=excluded.expires WHERE ip_regions.expires<=?',
            hash, address, now + 300, now, now);
    }
    return {address, maximum: country && country !== 'CN' ? settings.outside_limit : settings.ip_limit, retiredWeight: settings.retired_weight};
}

function json(response, status, data) {
    response.writeHead(status, {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store'});
    response.end(JSON.stringify(data));
}
const server = createServer(async (request, response) => {
    response.setHeader('X-Content-Type-Options', 'nosniff');
    const url = (request.url ?? '').split('?')[0];
    if (request.method === 'GET') {
        const page = publicSite.publicDemo(db, url);
        if (page) {
            response.writeHead(page.status, {'Content-Type': page.contentType, 'Cache-Control': 'no-store'});
            return response.end(page.body);
        }
    }
    if (url === '/hashwx.wasm' && request.method === 'GET') {
        try {
            const wasm = readFileSync(hashwx.wasmPath);
            response.writeHead(200, {'Content-Type': 'application/wasm', 'Cache-Control': 'public, max-age=3600'});
            return response.end(wasm);
        } catch {
            return json(response, 503, {error: 'unavailable'});
        }
    }
    const match = /^\/widget-chunks\/([0-9a-f]{16})\/bundle$/.exec(url);
    if (match && request.method === 'GET') {
        try {
            const {status, body} = widgetDelivery.delivery(db, match[1],
                request.headers['x-dino-salt'] ?? '', request.headers['x-dino-nonce'] ?? '', request.headers['x-dino-pow'] ?? '',
                clientRisk(request, Math.floor(Date.now()/1000), false).address, request.headers['x-dino-format'] ?? '');
            return json(response, status, body);
        } catch {
            return json(response, 503, {error: 'unavailable'});
        }
    }
    if ((url === '/load.js') && request.method === 'GET') {
        let widget;
        try {
            if (!widgetDelivery.allowLoader(db, clientRisk(request, Math.floor(Date.now() / 1000), false).address)) {
                return json(response, 429, {error: 'rate_limited'});
            }
            widget = widgetLoader.loadWidget(db, path);
            if (!widget) return json(response, 503, {error: 'widget_preparing'});
        } catch (error) {
            console.error('Widget generation failed:', error.stderr?.toString().trim() || error.code || error.name);
            return json(response, 503, {error: 'unavailable'});
        }
        response.writeHead(200, {'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store'});
        response.end(widget);
        return;
    }
    const handler = endpoints.get(url);
    if (!handler) return json(response, 404, {error: 'not_found'});
    if (request.method !== 'POST') {
        response.setHeader('Allow', 'POST');
        return json(response, 405, {error: 'method_not_allowed'});
    }
    let wrap;
    try {
        const chunks = [];
        let length = 0;
        for await (const chunk of request.iterator({destroyOnReturn: false})) {
            length += chunk.length;
            if (length > 16384) {
                response.setHeader('Connection', 'close');
                return json(response, 413, {error: 'body_too_large'});
            }
            chunks.push(chunk);
        }
        let data;
        try { data = JSON.parse(Buffer.concat(chunks)); } catch { throw fail(400, 'invalid_json'); }
        if (!data || typeof data !== 'object' || Array.isArray(data) || data.v !== config.version) throw fail(400, 'invalid_request');
        const now = Math.floor(Date.now() / 1000);
        const ip = url !== '/api/token' ? clientRisk(request, now, url === '/api/init') : null;
        if (ip) {
            consumeLimit('ip|' + ip.address, now, ip.maximum);
            const stageLimit = url === '/api/init' ? Math.ceil(ip.maximum / 2) : 24;
            consumeLimit(url.slice(5) + '|' + ip.address, now, Math.min(ip.maximum, stageLimit));
        }
        for (const table of ['challenges', 'tokens', 'limits', 'hashwx_gates', 'reputation','challenge_scope_v9','scoped_tokens_v9','challenge_timing','behavior_bursts','behavior_training_claims']) run('DELETE FROM ' + table + ' WHERE expires<=?', now);
        run('DELETE FROM behavior_motion_models WHERE expires<=coalesce((SELECT frozen_at FROM behavior_model_settings WHERE id=1),?)', now);
        const secure = protectedRequest(url.slice(5), data, now, request);
        wrap = secure.wrap;
        if (ip) {
            run('DELETE FROM request_load WHERE second<=?', now-6);
            run('INSERT INTO request_load VALUES(?,1) ON CONFLICT(second) DO UPDATE SET requests=requests+1', now);
        }
        if (url === '/api/init') secure.data.origin = request.headers.origin || ('http://' + request.headers.host);
        if (url === '/api/puzzle' || url === '/api/verify') {
            const gate = query('SELECT source FROM hashwx_gates WHERE id=? AND mark=? AND expires>?', secure.id, typeof secure.data.mark === 'string' ? secure.data.mark : '', now);
            const source = sha(secret + '|reputation|source|' + ip.address).toString('hex');
            consumeLimit('session|' + secure.id, now, 12, gate && gate.source !== source ? 3 : 1);
        }
        json(response, 200, wrap(url === '/api/init' ? handler(secure.data, now, ip, secure.key) : handler(secure.data, now, secure.id, ip)));
    } catch (error) {
        if (!error.status) console.error(error.name);
        if (error.retry) response.setHeader('Retry-After', String(error.retry));
        const failure = {error: error.status ? error.message : 'unavailable'};
        json(response, error.status ?? 503, wrap ? wrap(failure) : failure);
    }
});
server.listen(Number(process.env.PORT ?? 8081), process.env.HOST ?? '127.0.0.1');
