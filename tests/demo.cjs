'use strict';

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {mkdtempSync, rmSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join} = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {modes} = require('../shared/protocol.json');
const {publicDemo} = require('../web/public-demo.cjs');
const {sitePolicy} = require('../web/site-policy.cjs');

const tmp = mkdtempSync(join(tmpdir(), 'dino-demo-test-'));
let db;
try {
    const database = join(tmp, 'fixture.sqlite');
    const origin = 'https://demo.example';
    const register = (...flags) => execFileSync(process.execPath, [join(__dirname, '../demo/register.cjs'), origin, ...flags],
        {env: {...process.env, DINO_DB: database}});
    register();
    db = new DatabaseSync(database);
    const fixture = mode => ({site_key: 'dino-demo-' + mode, origin, purpose: 'verify'});
    assert.equal(publicDemo(db, '/').status, 200);
    assert.equal(publicDemo(db, '/demo.html').status, 404);
    assert.throws(() => sitePolicy(db, fixture('text')), {status:403});
    register('--enable');
    assert.equal(publicDemo(db, '/demo.html').status, 200);
    assert.match(publicDemo(db, '/').body, /href="demo.html"/);
    for (const mode of modes) assert.equal(sitePolicy(db, fixture(mode)).mode, mode);
    assert.equal(db.prepare('SELECT count(DISTINCT auth_hash) AS n FROM captcha_app_credentials').get().n, modes.length + 1);
    db.exec('UPDATE demo_settings SET enabled=0');
    assert.equal(publicDemo(db, '/demo.js').status, 404);
    assert.doesNotMatch(publicDemo(db, '/').body, /href="demo.html"/);
    assert.throws(() => sitePolicy(db, fixture('auto')), {status:403});
} finally {
    db?.close();
    rmSync(tmp, {recursive:true,force:true});
}
console.log('Demo registration, per-mode selection and visibility verified.');
