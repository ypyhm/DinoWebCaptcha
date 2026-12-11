'use strict';

const {createHash, createHmac, randomBytes, randomInt, timingSafeEqual} = require('node:crypto');

const modes = ['slider', 'slider-v2', 'curve', 'icon', 'text'];
const name = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$/;
const fail = (status, message) => Object.assign(new Error(message), {status});
const validName = value => typeof value === 'string' && name.test(value);

function canonicalOrigin(value) {
    if (typeof value !== 'string' || value.length > 256) return null;
    try {
        const url = new URL(value);
        return ['http:', 'https:'].includes(url.protocol) && url.origin === value ? url.origin : null;
    } catch { return null; }
}

function sitePolicy(db, input, reputationSubject) {
    const origin = canonicalOrigin(input.origin);
    const key = input.site_key;
    const purpose = input.purpose ?? 'verify';
    if (!origin || !validName(key) || !validName(purpose) ||
        (input.mode !== undefined && input.mode !== 'auto') || input.allowed_modes !== undefined) {
        throw fail(400, 'invalid_site_context');
    }
    const site = db.prepare('SELECT * FROM captcha_sites WHERE site_key=?').get(key);
    if (!site || site.origin !== origin || !JSON.parse(site.purposes).includes(purpose)) throw fail(403, 'site_not_allowed');
    if (db.prepare('SELECT 1 FROM demo_sites CROSS JOIN demo_settings WHERE site_key=? AND demo_settings.enabled=0').get(key)) {
        throw fail(403, 'site_not_allowed');
    }
    const allowed = JSON.parse(site.allowed_modes);
    const now = Math.floor(Date.now() / 1000);
    const {flow, flow_exp: expires, flow_proof: proof} = input;
    if (flow !== undefined || expires !== undefined || proof !== undefined) {
        if (typeof flow !== 'string' || !/^[0-9a-f]{32}$/.test(flow) ||
            !Number.isSafeInteger(expires) || expires <= now || expires > now + 180 ||
            typeof proof !== 'string' || !/^[0-9a-f]{64}$/.test(proof)) throw fail(403, 'invalid_business_binding');
        const credential = db.prepare('SELECT auth_hash FROM captcha_app_credentials WHERE site_key=?').get(key)?.auth_hash;
        if (!credential) throw fail(403, 'invalid_business_binding');
        const expected = createHmac('sha256', Buffer.from(credential, 'hex'))
            .update(['dino-v9-flow', key, purpose, origin, flow, expires].join('|')).digest();
        if (!timingSafeEqual(expected, Buffer.from(proof, 'hex'))) throw fail(403, 'invalid_business_binding');
    }
    const qps = db.prepare('SELECT coalesce(sum(requests),0)/5.0 AS qps FROM request_load WHERE second>?').get(now - 5).qps;
    const pressure = qps >= 100 ? 2 : Number(qps >= 30);
    const ordered = modes.filter(mode => allowed.includes(mode));
    if (!ordered.length) throw fail(403, 'mode_not_allowed');
    const score = reputationSubject ? db.prepare('SELECT score FROM reputation WHERE subject=? AND expires>?')
        .get(reputationSubject, now)?.score ?? 0 : 0;
    const risk = score >= 12 ? 2 : Number(score >= 8);
    const strongest = ordered.at(-1);
    const available = strongest === 'text' && ordered.includes('icon') && pressure + risk === 0
        ? ['text', 'icon'] : [strongest];
    return {mode: available[randomInt(available.length)], site_key: key, purpose, origin, audience: site.audience, pressure, flow: flow ?? ''};
}

function putSite(db, input, {demo = false} = {}) {
    if (!input || typeof input !== 'object') throw fail(400, 'invalid_site_context');
    const origin = canonicalOrigin(input.origin);
    const {site_key: key, audience, purposes, allowed_modes: allowed} = input;
    if (!origin || !validName(key) || typeof audience !== 'string' || !audience || audience.length > 256 ||
        !Array.isArray(purposes) || !purposes.length || purposes.length > 16 || !purposes.every(validName) ||
        !Array.isArray(allowed) || !allowed.length || allowed.length > modes.length || !allowed.every(mode => modes.includes(mode))) {
        throw fail(400, 'invalid_site_context');
    }
    db.exec('BEGIN IMMEDIATE');
    try {
        const existing = db.prepare('SELECT 1 FROM captcha_sites WHERE site_key=?').get(key);
        db.prepare(`INSERT INTO captcha_sites VALUES(?,?,?,?,?)
            ON CONFLICT(site_key) DO UPDATE SET origin=excluded.origin,audience=excluded.audience,
            purposes=excluded.purposes,allowed_modes=excluded.allowed_modes`).run(key,origin,audience,JSON.stringify(purposes),JSON.stringify(allowed));
        const secret = existing ? undefined : rotateAppSecret(db, key);
        if (demo) db.prepare('INSERT OR IGNORE INTO demo_sites(site_key) VALUES(?)').run(key);
        db.exec('COMMIT');
        return secret;
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}

function rotateAppSecret(db, key) {
    if (!validName(key) || !db.prepare('SELECT 1 FROM captcha_sites WHERE site_key=?').get(key)) throw fail(404, 'site_not_found');
    const secret = 'dino_app_' + randomBytes(32).toString('hex');
    const hash = createHash('sha256').update('Bearer ' + secret).digest('hex');
    db.prepare(`INSERT INTO captcha_app_credentials VALUES(?,?)
        ON CONFLICT(site_key) DO UPDATE SET auth_hash=excluded.auth_hash`).run(key, hash);
    return secret;
}

module.exports = {sitePolicy, putSite, rotateAppSecret};
