'use strict';
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomBytes} = require('node:crypto');
const {mkdtempSync, readFileSync, rmSync} = require('node:fs');
const {createServer} = require('node:net');
const {tmpdir} = require('node:os');
const {join} = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {PNG} = require('pngjs');
const {createLookup, publicIp} = require('../admin/ipnet.cjs');

async function verify() {
    const directory = mkdtempSync(join(tmpdir(), 'dino-admin-'));
    const dbPath = join(directory, 'test.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec(readFileSync(join(__dirname, '../shared/schema.sql'), 'utf8'));
    const holder = createServer().listen(0, '127.0.0.1');
    await once(holder, 'listening');
    const {port} = holder.address();
    await new Promise(resolve => holder.close(resolve));
    const secret = randomBytes(32).toString('hex');
    const child = spawn(process.execPath, [join(__dirname, '../admin/server.cjs')], {
        env: {...process.env, DINO_DB: dbPath, DINO_ADMIN_PORT: String(port), DINO_ADMIN_SECRET: secret},
        stdio: ['ignore', 'pipe', 'inherit'],
    });
    try {
        await Promise.race([once(child.stdout, 'data'), once(child, 'exit').then(() => { throw Error('Admin exited'); })]);
        const base = 'http://127.0.0.1:' + port;
        const call = (path, method, body) => fetch(base + path, {method, body, headers: {Authorization: 'Bearer ' + secret}});
        assert.equal((await fetch(base + '/settings')).status, 401);
        assert.equal((await fetch(base + '/model/export')).status, 401);
        assert.equal((await fetch(base + '/model/import', {method:'POST'})).status, 401);
        assert.equal((await fetch(base + '/sites/credential', {method: 'POST'})).status, 401);
        const site = {site_key: 'checkout', origin: 'https://shop.example', audience: 'orders', purposes: ['pay'], allowed_modes: ['slider']};
        const first = await (await call('/sites', 'POST', JSON.stringify(site))).json();
        const second = await (await call('/sites', 'POST', JSON.stringify({...site, site_key: 'account', audience: 'users'}))).json();
        assert.match(first.app_secret, /^dino_app_[a-f0-9]{64}$/);
        assert.match(second.app_secret, /^dino_app_[a-f0-9]{64}$/);
        assert.notEqual(first.app_secret, second.app_secret);
        const sites = (await (await call('/sites', 'GET')).json()).sites;
        assert.deepEqual(sites.map(site => [site.site_key, site.has_secret]), [['account', 1], ['checkout', 1]]);
        assert.ok(sites.every(site => !('auth_hash' in site) && !('app_secret' in site)));
        assert.equal((await (await call('/sites', 'POST', JSON.stringify(site))).json()).app_secret, undefined);
        const rotated = await (await call('/sites/credential', 'POST', JSON.stringify({site_key: 'checkout'}))).json();
        assert.match(rotated.app_secret, /^dino_app_[a-f0-9]{64}$/);
        assert.notEqual(rotated.app_secret, first.app_secret);
        assert.equal((await call('/settings', 'POST', JSON.stringify({ipnet_enabled: 1}))).status, 400);
        assert.equal((await call('/settings', 'POST', JSON.stringify({chunk_count: 2}))).status, 400);
        assert.equal((await call('/settings', 'POST', JSON.stringify({flatten_percent: 25}))).status, 400);
        assert.equal((await call('/settings', 'POST', JSON.stringify({behavior_mode: 3}))).status, 400);
        assert.equal((await call('/settings', 'POST', JSON.stringify({behavior_mode: 1}))).status, 200);
        db.prepare('INSERT INTO behavior_daily VALUES(?,?,?,?)').run(Math.floor(Date.now()/86400000), 7, 3, 1);
        const behaviorSnapshot = await (await call('/settings', 'GET')).json();
        assert.equal(behaviorSnapshot.settings.behavior_mode, 1);
        assert.deepEqual(behaviorSnapshot.behavior, {assessed: 7, elevated: 3, retried: 1});
        const overview = await (await call('/overview?period=1')).json();
        assert.deepEqual(overview.series.map(({assessed, elevated, retried}) => [assessed,elevated,retried]), [[7,3,1]]);
        assert.equal(overview.apps, 2);
        assert.equal((await call('/overview?period=99')).status, 400);
        db.prepare('INSERT INTO behavior_models VALUES(?,?,?,?,?,?,?,?,?)')
            .run('checkout', 'slider', 'mouse', 32, 4300, 910, 900, 200, Math.floor(Date.now()/1000));
        db.prepare('INSERT INTO behavior_models VALUES(?,?,?,?,?,?,?,?,?)')
            .run('account', 'text', 'touch', 2, 6500, 1800, 1900, 500, Math.floor(Date.now()/1000));
        assert.deepEqual((await (await call('/settings', 'GET')).json()).learning, {cohorts: 2, ready: 1, samples: 34});
        for (const metric of ['pause_ratio','retrace_ratio','speed_variation','vertical_ratio']) {
            db.prepare('INSERT INTO behavior_motion_models VALUES(?,?,?,?,?,?,?)')
                .run('checkout', 'slider', metric, 32, 0.1, 0.08, Math.floor(Date.now()/1000) + 60);
        }
        assert.deepEqual((await (await call('/settings', 'GET')).json()).trajectoryLearning, {cohorts: 1, ready: 1, samples: 32});
        const exported = await call('/model/export');
        assert.match(exported.headers.get('content-disposition'), /\.modal"/);
        const model = await exported.json();
        assert.equal(model.format, 'dinowebcaptcha.behavior-model');
        assert.equal(model.version, 2);
        assert.equal(model.trajectoryCohorts.length, 4);
        assert.equal(model.cohorts.length, 2);
        assert.ok(model.cohorts.every(cohort => !('source' in cohort) && !('device' in cohort)));
        const frozen = await (await call('/model/state','POST','{"frozen":true}')).json();
        assert.ok(Number.isInteger(frozen.frozenAt));
        const bad = {...model, trajectoryCohorts:model.trajectoryCohorts.slice(1)};
        assert.equal((await call('/model/import','POST',JSON.stringify(bad))).status, 400);
        db.exec("UPDATE behavior_motion_models SET center=.5");
        assert.deepEqual(await (await call('/model/import','POST',JSON.stringify(model))).json(), {timing:2,trajectory:1});
        assert.equal(db.prepare('SELECT max(center) AS value FROM behavior_motion_models').get().value, .1);
        assert.equal((await (await call('/settings')).json()).frozenAt, frozen.frozenAt);
        assert.deepEqual(await (await call('/model/state','POST','{"frozen":false}')).json(), {frozenAt:null});
        assert.equal((await call('/settings', 'POST', JSON.stringify({demo_enabled: 1}))).status, 400);
        assert.equal((await call('/settings', 'POST', JSON.stringify({rotation_minutes: 15, lead_minutes: 2,
            obfuscation: 'light', outside_limit: 7, scatter: 4, chunk_count: 3, self_defending: 1, string_calls: 0, flatten_percent:15}))).status, 200);
        const {settings: saved} = await (await call('/settings', 'GET')).json();
        assert.deepEqual([saved.chunk_count, saved.self_defending, saved.string_calls], [3, 1, 0]);
        assert.equal(saved.flatten_percent, 15);
        const settings = db.prepare('SELECT * FROM runtime_policy').get();
        assert.equal(settings.lifetime, 900);
        assert.equal(settings.outside_limit, 7);
        assert.equal(settings.scatter, 4);
        assert.equal(db.prepare("SELECT rotation_request FROM configuration").get().rotation_request, 1);
        const png = new PNG({width: 64, height: 32});
        png.data.fill(255);
        const upload = await call('/background', 'POST', PNG.sync.write(png));
        assert.equal(upload.status, 201);
        const {id} = await upload.json();
        assert.equal(db.prepare('SELECT length(rgb) AS n FROM backgrounds WHERE id=?').get(id).n, 135000);
        const preview = await call('/background/' + id, 'GET');
        assert.equal(preview.status, 200);
        assert.equal(preview.headers.get('content-type'), 'image/png');
        const image = PNG.sync.read(Buffer.from(await preview.arrayBuffer()));
        assert.equal(image.width, 300);
        assert.equal(image.height, 150);
        assert.equal((await fetch(base + '/background/' + id)).status, 401);
        assert.equal((await call('/background/' + id, 'DELETE')).status, 200);
        assert.equal((await call('/background/' + id, 'GET')).status, 404);
    } finally {
        child.kill();
        await once(child, 'exit');
    }

    try {
        assert.equal(publicIp('203.0.113.7'), null);
        assert.equal(publicIp('::ffff:127.0.0.1'), null);
        assert.equal(publicIp('8.8.8.8'), '8.8.8.8');
        const now = Math.floor(Date.now() / 1000);
        db.exec("UPDATE configuration SET ipnet_enabled=1");
        const queue = db.prepare('INSERT INTO ip_regions(hash,pending_ip,expires) VALUES(?,?,?)');
        queue.run('first', '8.8.8.8', now + 300);
        queue.run('second', '9.9.9.9', now + 300);
        let calls = 0;
        const lookup = createLookup(db, async () => {
            calls++;
            return new Response('', {status: 429, headers: {'Retry-After': '420'}});
        });
        await lookup();
        await lookup();
        assert.equal(calls, 1);
        assert.equal(db.prepare("SELECT pending_ip FROM ip_regions WHERE hash='first'").get().pending_ip, null);
        assert.ok(db.prepare("SELECT expires FROM limits WHERE bucket='ipnet-global'").get().expires >= now + 420);
        console.log('Admin authentication, settings, image upload, and IPNet cooldown passed.');
    } finally {
        db.close();
        rmSync(directory, {recursive: true, force: true});
    }
}
verify().catch(error => { console.error(error); process.exitCode = 1; });
