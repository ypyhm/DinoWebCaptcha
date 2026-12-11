'use strict';

const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {modes} = require('../shared/protocol.json');
const {putSite} = require('../web/site-policy.cjs');

const [origin, ...flags] = process.argv.slice(2);
if (!origin || !process.env.DINO_DB || flags.some(flag => flag !== '--enable')) {
    throw new Error('Usage: DINO_DB=/path/captcha.sqlite node demo/register.cjs https://example.com [--enable]');
}
const db = new DatabaseSync(process.env.DINO_DB);
try {
    db.exec('PRAGMA busy_timeout=4000; PRAGMA journal_mode=WAL;');
    db.exec(readFileSync(join(__dirname, '../shared/schema.sql'), 'utf8'));
    for (const mode of ['auto', ...modes]) {
        const key = 'dino-demo-' + mode;
        // Only apply policy changes to keys owned by this registry.
        if (db.prepare('SELECT 1 FROM captcha_sites WHERE site_key=?').get(key) &&
            !db.prepare('SELECT 1 FROM demo_sites WHERE site_key=?').get(key)) {
            throw new Error('Demo site key is already owned by another application: ' + key);
        }
        putSite(db, {site_key: key, origin, audience: 'dinowebcaptcha-demo:' + mode,
            purposes: ['verify'], allowed_modes: mode === 'auto' ? modes : [mode]}, {demo: true});
    }
    if (flags.includes('--enable')) db.prepare('UPDATE demo_settings SET enabled=1 WHERE id=1').run();
    console.log('Registered demo apps:', ['auto', ...modes].join(', '));
} finally {
    db.close();
}
