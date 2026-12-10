'use strict';

const {createHash, randomBytes} = require('node:crypto');

const modes = ['slider', 'slider-v2', 'curve', 'text', 'icon'];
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
    const key = input.site_key ?? 'default';
    const purpose = input.purpose ?? 'verify';
    const requested = ['click', 'auto', undefined].includes(input.mode) ? 'auto' : input.mode;
    if (!origin || !validName(key) || !validName(purpose) || (requested !== 'auto' && !modes.includes(requested))) {
        throw fail(400, 'invalid_site_context');
    }
    const site = db.prepare('SELECT * FROM captcha_sites WHERE site_key=?').get(key);
    const provisioned = db.prepare('SELECT 1 FROM captcha_sites LIMIT 1').get();
    if ((site && (site.origin !== origin || !JSON.parse(site.purposes).includes(purpose))) ||
        (!site && (provisioned || key !== 'default'))) throw fail(403, 'site_not_allowed');
    const allowed = site ? JSON.parse(site.allowed_modes) : modes;
    const preferred = input.allowed_modes ?? allowed;
    if (!Array.isArray(preferred) || !preferred.length || preferred.length > modes.length ||
        preferred.some(mode => !allowed.includes(mode))) throw fail(403, 'mode_not_allowed');
    if (requested !== 'auto' && !preferred.includes(requested)) throw fail(403, 'mode_not_allowed');
    const now = Math.floor(Date.now() / 1000);
    const qps = db.prepare('SELECT coalesce(sum(requests),0)/5.0 AS qps FROM request_load WHERE second>?').get(now - 5).qps;
    const pressure = qps >= 100 ? 2 : Number(qps >= 30);
    const ordered = modes.filter(mode => preferred.includes(mode));
    const available = requested === 'auto' ? ordered : [requested];
    const score = reputationSubject ? db.prepare('SELECT score FROM reputation WHERE subject=? AND expires>?')
        .get(reputationSubject, now)?.score ?? 0 : 0;
    const risk = score >= 12 ? 2 : Number(score >= 8);
    const chosen = Math.min(available.length - 1, pressure + risk);
    return {mode: available[chosen], site_key: key, purpose, origin, audience: site?.audience ?? origin, pressure};
}

function putSite(db, input) {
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
