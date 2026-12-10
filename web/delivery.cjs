'use strict';

const {randomBytes, createHmac} = require('node:crypto');
const {DatabaseSync} = require('node:sqlite');
const {canonicalIp} = require('./risk-identity.cjs');
const {verify} = require('./hashwx.cjs');

function sourceKey(address) {
    const secret = process.env.DINO_SECRET;
    if (!secret || Buffer.byteLength(secret) < 32) throw new Error('DINO_SECRET must contain at least 32 bytes');
    const canonical = canonicalIp(address) || 'unknown';
    return createHmac('sha256', secret).update('widget-source|' + canonical).digest('hex');
}

function quota(name, fallback) {
    const value = Number(process.env[name] ?? fallback);
    return Number.isSafeInteger(value) && value > 0 && value <= 100000 ? value : fallback;
}

function useQuota(db, bucket, now, maximum) {
    const expiry = (Math.floor(now / 60) + 1) * 60;
    db.prepare('DELETE FROM widget_limits WHERE expires<=?').run(now);
    return Boolean(db.prepare(`INSERT INTO widget_limits VALUES(?,?,1)
        ON CONFLICT(bucket) DO UPDATE SET hits=hits+1 WHERE hits<? RETURNING hits`).get(bucket + '|' + expiry, expiry, maximum));
}

function allowLoader(db, address) {
    return useQuota(db, 'loader|' + sourceKey(address), Math.floor(Date.now() / 1000), quota('DINO_LOADER_IP_RPM', 240));
}

function delivery(db, generation, salt, nonce, algorithm, address = "127.0.0.1", format = '') {
    const error = (status, code) => ({status, body: {error: code}});
    const now = Math.floor(Date.now() / 1000);
    const source = sourceKey(address);
    db.prepare('DELETE FROM widget_ticket_source WHERE expires<=?').run(now);
    if (!useQuota(db, 'ip|' + source, now, quota('DINO_BUNDLE_IP_RPM', 240))) return error(429, 'rate_limited');
    const exists = db.prepare('SELECT 1 FROM protected_widget_chunks_v8 JOIN widget_protocol_v9 USING(generation) WHERE generation=? LIMIT 1');
    if (!/^[0-9a-f]{16}$/.test(generation) || !exists.get(generation)) return error(404, 'not_found');
    const wireFormat = db.prepare('SELECT format FROM widget_wire_formats WHERE generation=?').get(generation)?.format ?? '';
    if (format !== wireFormat) return error(426, 'resource_format_mismatch');
    const compatible = (!salt && !nonce && algorithm === 'sha256') || /^s[0-9a-f]{64}$/.test(salt);
    if (compatible && !db.prepare('SELECT sha256_compat FROM pow_compatibility WHERE id=1').get().sha256_compat) {
        return error(403, 'browser_update_required');
    }
    if (!salt && !nonce) {
        const issued = (algorithm === 'sha256' ? 's' : '') + randomBytes(32).toString('hex');
        const work = algorithm === 'sha256' ? 20000 : 10000;
        const lifetime = algorithm === 'sha256' ? 120 : 60;
        db.exec('BEGIN IMMEDIATE');
        try {
            const sourceCount = db.prepare('SELECT count(*) AS count FROM widget_ticket_source WHERE source=? AND expires>?')
                .get(source, now).count;
            if (sourceCount >= quota('DINO_BUNDLE_IP_ACTIVE', 64) ||
                !useQuota(db, 'gen|' + generation, now, quota('DINO_BUNDLE_GEN_RPM', 2400)) ||
                !db.prepare(`INSERT INTO widget_delivery SELECT ?,?,? WHERE
                    (SELECT count(*) FROM widget_delivery WHERE expires>?) < ?`).run(issued, generation, now + lifetime,
                    now, quota('DINO_BUNDLE_ACTIVE', 8192)).changes) {
                db.exec('ROLLBACK');
                return error(429, 'rate_limited');
            }
            db.prepare('INSERT INTO widget_ticket_source VALUES(?,?,?)').run(issued, source, now + lifetime);
            db.prepare('DELETE FROM widget_delivery WHERE expires<=?').run(now);
            db.exec('COMMIT');
        } catch (cause) {
            db.exec('ROLLBACK');
            throw cause;
        }
        return {status: 428, body: {salt: issued, work}};
    }
    if (!/^s?[0-9a-f]{64}$/.test(salt) ||
        !db.prepare(`DELETE FROM widget_delivery WHERE salt=? AND generation=? AND expires>?
            AND EXISTS (SELECT 1 FROM widget_ticket_source WHERE widget_ticket_source.salt=widget_delivery.salt AND source=? AND expires>?)
            RETURNING salt`).get(salt, generation, now, source, now) ||
        !verify(salt, nonce, salt.startsWith('s') ? 20000 : 10000)) {
        db.prepare('DELETE FROM widget_ticket_source WHERE salt=? AND source=? AND NOT EXISTS (SELECT 1 FROM widget_delivery WHERE salt=?)')
            .run(salt, source, salt);
        return error(403, 'invalid_proof');
    }
    db.prepare('DELETE FROM widget_ticket_source WHERE salt=?').run(salt);
    const rows = db.prepare('SELECT id,source FROM protected_widget_chunks_v8 WHERE generation=?').all(generation);
    if (rows.length < 3 || rows.length > 8) return error(404, 'not_found');
    return {status: 200, body: {[wireFormat || 'chunks']: Object.fromEntries(rows.map(row => [row.id, row.source]))}};
}

if (require.main === module) {
    const [file, generation, salt = '', nonce = '', algorithm = '', format = ''] = process.argv.slice(2);
    const db = new DatabaseSync(file);
    try {
        db.exec('PRAGMA busy_timeout=4000');
        process.stdout.write(JSON.stringify(delivery(db, generation, salt, nonce, algorithm, undefined, format)));
    } finally { db.close(); }
}
module.exports = {delivery, allowLoader};
