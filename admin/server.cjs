'use strict';

const {putSite, rotateAppSecret} = require('../web/site-policy.cjs');
const protocol = require('../shared/protocol.json');
const {execFile} = require('node:child_process');
const {createServer} = require('node:http');
const {createHash, timingSafeEqual} = require('node:crypto');
const {readFileSync, mkdirSync} = require('node:fs');
const {resolve, dirname, join} = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {PNG} = require('pngjs');
const jpeg = require('jpeg-js');
const {createLookup} = require('./ipnet.cjs');
const {modelState, setFrozen, exportModel, importModel} = require('./behavior-model.cjs');

const root = join(__dirname, '..');
const file = process.env.DINO_DB && resolve(process.env.DINO_DB);
const secret = process.env.DINO_ADMIN_SECRET ?? '';
if (!file || Buffer.byteLength(secret) < 32) throw new Error('Set DINO_DB and a separate DINO_ADMIN_SECRET of 32 bytes or more.');
if (secret === process.env.DINO_SECRET) throw new Error('Use a separate admin secret.');
mkdirSync(dirname(file), {recursive: true, mode: 0o700});
const db = new DatabaseSync(file);
db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;');
db.exec(readFileSync(join(root, 'shared/schema.sql'), 'utf8'));
const lookup = createLookup(db);
const tick = setInterval(() => lookup().catch(error => console.error(error.name)), 2500);
tick.unref();
const policy = {
    rotation_minutes: [5, 1440], lead_minutes: [0, 120], success_limit: [1, 100000],
    grace_minutes: [1, 120], ip_limit: [1, 10000], outside_limit: [1, 10000],
    fingerprint_limit: [1, 10000], retired_weight: [0, 10], scatter: [0, 6], behavior_mode: [0, 2], demo_enabled: [0, 1],
    ipnet_enabled: [0, 1], ipnet_per_minute: [1, 20], sha256_compat: [0, 1], chunk_count: [0, 5], self_defending: [0, 1], string_calls: [0, 1],
};
const digest = text => createHash('sha256').update(text).digest();
const fail = (status, message) => Object.assign(new Error(message), {status});

function saveSettings(input) {
    if (!input || Array.isArray(input) || typeof input !== 'object') throw fail(400, '无效设置');
    if (Object.hasOwn(input, 'chunk_count') && ![0, 3, 4, 5].includes(input.chunk_count)) throw fail(400, '无效分块数量');
    const chunkKeys = ['chunk_count', 'self_defending', 'string_calls'];
    for (const [key, value] of Object.entries(input)) {
        if (key === 'ipnet_noncommercial') continue;
        if (key === 'obfuscation') {
            if (value !== 'light' && value !== 'original') throw fail(400, '无效混淆档位');
        } else if (!Object.hasOwn(policy, key) || !Number.isInteger(value) || value < policy[key][0] || value > policy[key][1]) {
            throw fail(400, '无效参数 ' + key);
        }
    }
    db.exec('BEGIN IMMEDIATE');
    try {
        const before = db.prepare('SELECT * FROM configuration WHERE id=1').get();
        if (input.ipnet_enabled === 1 && before.ipnet_enabled !== 1 && input.ipnet_noncommercial !== true) {
            throw fail(400, '请确认 IPNet 免费档用于非商用场景，并允许发送访客公网 IP');
        }
        const combined = {...before, ...input};
        if (combined.lead_minutes >= combined.rotation_minutes) throw fail(400, '提前量要小于换代周期');
        const otherSettings = ['ipnet_noncommercial', 'sha256_compat', 'behavior_mode', 'demo_enabled', ...chunkKeys];
        const keys = Object.keys(input).filter(key => !otherSettings.includes(key));
        if (keys.length) {
            const fields = keys.map(key => key + '=?');
            db.prepare('UPDATE configuration SET ' + fields.join(',') + ' WHERE id=1').run(...keys.map(key => input[key]));
        }
        if (input.ipnet_enabled === 0) db.exec('DELETE FROM ip_regions WHERE pending_ip IS NOT NULL');
        if (Object.hasOwn(input, 'sha256_compat')) db.prepare('UPDATE pow_compatibility SET sha256_compat=? WHERE id=1').run(input.sha256_compat);
        if (Object.hasOwn(input, 'behavior_mode')) db.prepare('UPDATE behavior_policy SET mode=? WHERE id=1').run(input.behavior_mode);
        if (Object.hasOwn(input, 'demo_enabled')) {
            if (input.demo_enabled && db.prepare('SELECT count(*) AS total FROM demo_sites').get().total !== protocol.modes.length + 1) {
                throw fail(400, '请先注册演示应用');
            }
            db.prepare('UPDATE demo_settings SET enabled=? WHERE id=1').run(input.demo_enabled);
        }
        const chunks = db.prepare('SELECT * FROM chunk_build_settings WHERE id=1').get();
        const nextChunks = chunkKeys.map(key => input[key] ?? chunks[key]);
        const chunkChanged = chunkKeys.some((key, index) => chunks[key] !== nextChunks[index]);
        if (chunkChanged) db.prepare('UPDATE chunk_build_settings SET chunk_count=?, self_defending=?, string_calls=? WHERE id=1').run(...nextChunks);
        const rotate = combined.obfuscation !== before.obfuscation || chunkChanged;
        if (rotate) db.exec('UPDATE configuration SET rotation_request=rotation_request+1 WHERE id=1');
        db.exec('COMMIT');
        return rotate;
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}

function saveImage(data) {
    let image;
    try {
        if (data.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'))) {
            const w = data.readUInt32BE(16), h = data.readUInt32BE(20);
            if (w * h > 4200000 || w < 32 || h < 32) throw new Error();
            image = PNG.sync.read(data);
        } else if (data[0] === 255 && data[1] === 216) {
            image = jpeg.decode(data, {maxResolutionInMP: 4, maxMemoryUsageInMB: 64, useTArray: true});
        } else throw new Error();
        if (image.width < 32 || image.height < 32) throw new Error();
    } catch {
        throw fail(400, '请上传可读取的 PNG 或 JPEG，最大约 400 万像素');
    }
    const rgb = Buffer.alloc(300 * 150 * 3);
    const w = Math.min(image.width, image.height * 2), h = w / 2;
    for (let y = 0; y < 150; y++) {
        for (let x = 0; x < 300; x++) {
            const sx = Math.floor((image.width - w) / 2 + x * w / 300);
            const sy = Math.floor((image.height - h) / 2 + y * h / 150);
            const from = (sy * image.width + sx) * 4, to = (y * 300 + x) * 3;
            const alpha = image.data[from + 3] / 255;
            for (let c = 0; c < 3; c++) rgb[to + c] = Math.round(image.data[from + c] * alpha + 245 * (1 - alpha));
        }
    }
    const stored = db.prepare('INSERT INTO backgrounds(rgb,created) SELECT ?,? WHERE (SELECT count(*) FROM backgrounds)<64')
        .run(rgb, Math.floor(Date.now() / 1000));
    if (!stored.changes) throw fail(409, '题图库已满，请先删除旧图');
    return Number(stored.lastInsertRowid);
}

async function body(req, max) {
    let total = 0;
    const blocks = [];
    for await (const block of req.iterator({destroyOnReturn: false})) {
        total += block.length;
        if (total > max) throw fail(413, '请求过大');
        blocks.push(block);
    }
    return Buffer.concat(blocks);
}
async function readRemote(response, max) {
    if (!response.ok || !response.body) throw fail(502, '图像服务暂不可用');
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    try {
        while (true) {
            const {done, value} = await reader.read();
            if (done) return Buffer.concat(chunks);
            size += value.byteLength;
            if (size > max) throw fail(413, '生成的图片尺寸过大');
            chunks.push(value);
        }
    } finally {
        await reader.cancel();
    }
}
let generating = false;
async function generate(input) {
    const key = typeof input?.key === 'string' && input.key.trim() || process.env.DINO_IMAGE_API_KEY;
    if (!key) throw fail(400, '请填写智谱图像 API Key');
    if (generating) throw fail(409, '已有生成任务');
    generating = true;
    try {
        const prompt = typeof input.prompt === 'string' ? input.prompt.trim().slice(0, 300) : '';
        const response = await fetch('https://open.bigmodel.cn/api/paas/v4/images/generations', {
            method: 'POST', redirect: 'error', signal: AbortSignal.timeout(60000),
            headers: {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'},
            body: JSON.stringify({model: process.env.DINO_IMAGE_MODEL || 'cogview-3-flash',
                prompt: prompt || '柔和背景，风景插画，清晰纹理，横向构图，无文字或水印'}),
        });
        const result = JSON.parse((await readRemote(response, 65536)).toString());
        const url = new URL(result.data?.[0]?.url);
        if (url.protocol !== 'https:' || url.username || url.password ||
            !/(^|\.)(bigmodel\.cn|chatglm\.cn|zhipuai\.cn)$/i.test(url.hostname)) throw fail(502, '图像服务返回地址无效');
        const image = await fetch(url, {redirect: 'error', signal: AbortSignal.timeout(12000)});
        return saveImage(await readRemote(image, 6 * 1024 * 1024));
    } finally {
        generating = false;
    }
}

function generationStatus() {
    const policy = db.prepare('SELECT * FROM runtime_policy').get();
    const generation = db.prepare('SELECT id,created,successes FROM js_generations WHERE retired IS NULL').get() ?? null;
    const now = Math.floor(Date.now() / 1000);
    const building = Boolean(db.prepare('SELECT 1 FROM js_build_lock WHERE until>?').get(now));
    return {generation, building, pending: policy.rotation_request !== policy.rotation_applied,
        nextAt: generation ? generation.created + policy.lifetime - policy.lead : null, limit: policy.successes};
}

let rotation;
function startRotation() {
    if (rotation) return;
    rotation = execFile(process.execPath, [join(root, 'web/generations.cjs'), file, '--once'],
        {timeout: 90000, windowsHide: true}, error => {
            rotation = null;
            if (error) console.error('Widget rotation failed:', error.code ?? error.name);
        });
}

function json(res, status, data) {
    res.writeHead(status, {'Content-Type': 'application/json; charset=utf-8'});
    res.end(JSON.stringify(data));
}
function parse(bytes) {
    try { return JSON.parse(bytes); } catch { throw fail(400, '无效 JSON'); }
}

const page = readFileSync(join(__dirname, 'index.html'));
const script = readFileSync(join(__dirname, 'panel.js'));
createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src blob:; frame-ancestors 'none'");
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname;
    if (req.method === 'GET' && (path === '/' || path === '/panel.js')) {
        res.writeHead(200, {'Content-Type': path === '/' ? 'text/html; charset=utf-8' : 'text/javascript; charset=utf-8'});
        return res.end(path === '/' ? page : script);
    }
    if (!timingSafeEqual(digest(req.headers.authorization ?? ''), digest('Bearer ' + secret))) return json(res, 401, {error: '管理密钥无效'});
    try {
        if (req.method === 'GET' && path === '/overview') {
            const period = url.searchParams.get('period') ?? '7';
            if (!['1','yesterday','7','30'].includes(period)) throw fail(400, '无效统计范围');
            const end = Math.floor(Date.now()/86400000) - Number(period === 'yesterday');
            const days = period === 'yesterday' ? 1 : Number(period);
            const start = end - days + 1;
            const series = db.prepare('SELECT day,assessed,elevated,retried FROM behavior_daily WHERE day BETWEEN ? AND ? ORDER BY day').all(start,end);
            const apps = db.prepare('SELECT count(*) AS total FROM captcha_sites').get().total;
            return json(res, 200, {apps, start, end, series});
        }
        if (req.method === 'GET' && path === '/generation') return json(res, 200, generationStatus());
        if (req.method === 'GET' && path === '/model/export') {
            const model = exportModel(db);
            res.writeHead(200, {'Content-Type': 'application/octet-stream',
                'Content-Disposition': 'attachment; filename="dino-behavior-' + model.exportedAt.slice(0,10) + '.modal"'});
            return res.end(JSON.stringify(model) + '\n');
        }
        if (req.method === 'POST' && path === '/model/import') {
            return json(res, 200, importModel(db, parse(await body(req, 2 * 1024 * 1024))));
        }
        if (req.method === 'POST' && path === '/model/state') {
            const {frozen} = parse(await body(req, 512)) ?? {};
            return json(res, 200, {frozenAt: setFrozen(db, frozen)});
        }
        if (req.method === 'GET' && path === '/sites') return json(res, 200, {sites: db.prepare(`
            SELECT captcha_sites.*, captcha_app_credentials.site_key IS NOT NULL AS has_secret
            FROM captcha_sites LEFT JOIN captcha_app_credentials USING (site_key) ORDER BY site_key`).all()});
        if (req.method === 'POST' && path === '/sites') {
            const appSecret = putSite(db, parse(await body(req, 8192)));
            return json(res, 200, {ok: true, app_secret: appSecret});
        }
        if (req.method === 'POST' && path === '/sites/credential') {
            const data = parse(await body(req, 1024));
            return json(res, 200, {app_secret: rotateAppSecret(db, data?.site_key)});
        }
        if (req.method === 'GET' && path === '/settings') {
            const settings = db.prepare('SELECT * FROM configuration WHERE id=1').get();
            settings.sha256_compat = db.prepare('SELECT sha256_compat FROM pow_compatibility WHERE id=1').get().sha256_compat;
            settings.behavior_mode = db.prepare('SELECT mode FROM behavior_policy WHERE id=1').get().mode;
            settings.demo_enabled = db.prepare('SELECT enabled FROM demo_settings WHERE id=1').get().enabled;
            const behavior = db.prepare(`SELECT coalesce(sum(assessed),0) AS assessed, coalesce(sum(elevated),0) AS elevated,
                coalesce(sum(retried),0) AS retried FROM behavior_daily WHERE day>=?`).get(Math.floor(Date.now()/86400000)-6);
            const frozenAt = modelState(db);
            const modelTime = frozenAt ?? Math.floor(Date.now()/1000);
            const learning = db.prepare(`SELECT count(*) AS cohorts, count(CASE WHEN samples>=32 THEN 1 END) AS ready,
                coalesce(sum(samples),0) AS samples FROM behavior_models WHERE updated>?`).get(modelTime-172800);
            const trajectoryLearning = db.prepare(`SELECT count(*) AS cohorts, count(CASE WHEN samples>=32 THEN 1 END) AS ready,
                coalesce(sum(samples),0) AS samples FROM (SELECT min(samples) AS samples FROM behavior_motion_models
                WHERE expires>? GROUP BY site_key,challenge_mode)`).get(modelTime);
            const backgrounds = db.prepare('SELECT id,created FROM backgrounds ORDER BY id DESC').all();
            Object.assign(settings, db.prepare('SELECT chunk_count,self_defending,string_calls FROM chunk_build_settings WHERE id=1').get());
            return json(res, 200, {settings, behavior, learning, trajectoryLearning, frozenAt, ...generationStatus(), backgrounds});
        }
        if (req.method === 'POST' && path === '/settings') {
            if (saveSettings(parse(await body(req, 8192)))) startRotation();
            return json(res, 200, {ok: true});
        }
        if (req.method === 'POST' && path === '/rotate') {
            db.exec('UPDATE configuration SET rotation_request=rotation_request+1 WHERE id=1');
            startRotation();
            return json(res, 202, {ok: true});
        }
        if (req.method === 'POST' && path === '/background') return json(res, 201, {id: saveImage(await body(req, 6 * 1024 * 1024))});
        if (req.method === 'POST' && path === '/generate') return json(res, 201, {id: await generate(parse(await body(req, 8192)))});
        const match = /^\/background\/([0-9]+)$/.exec(path);
        if (req.method === 'GET' && match) {
            const image = db.prepare('SELECT rgb FROM backgrounds WHERE id=?').get(Number(match[1]));
            if (!image) return json(res, 404, {error: '题图不存在'});
            const png = PNG.sync.write({width: 300, height: 150, data: Buffer.from(image.rgb)},
                {inputColorType: 2, colorType: 2, inputHasAlpha: false});
            res.writeHead(200, {'Content-Type': 'image/png'});
            return res.end(png);
        }
        if (req.method === 'DELETE' && match) {
            db.prepare('DELETE FROM backgrounds WHERE id=?').run(Number(match[1]));
            return json(res, 200, {ok: true});
        }
        return json(res, 404, {error: '未找到'});
    } catch (error) {
        if (!error.status) console.error(error.name);
        json(res, error.status ?? 503, {error: error.status ? error.message : '操作暂不可用'});
    }
}).listen(Number(process.env.DINO_ADMIN_PORT || 8090), '127.0.0.1', () => console.log('Admin: http://127.0.0.1:' + (process.env.DINO_ADMIN_PORT || 8090)));
