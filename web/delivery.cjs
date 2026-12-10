'use strict';

const {randomBytes, createHash} = require('node:crypto');
const {DatabaseSync} = require('node:sqlite');
const {verify} = require('./hashwx.cjs');

function delivery(db, generation, salt, nonce, algorithm, address = "127.0.0.1", format = '') {
    const error = (status, code) => ({status, body: {error: code}});
    const now = Math.floor(Date.now() / 1000);
    const source = createHash('sha256').update(address).digest('hex');
    const window = Math.floor(now / 60);
    const limit = db.prepare(`INSERT INTO widget_limits VALUES(?,?,1)
        ON CONFLICT(bucket) DO UPDATE SET hits=hits+1 RETURNING hits`);
    db.prepare('DELETE FROM widget_limits WHERE expires<=?').run(now);
    db.prepare('DELETE FROM widget_ticket_source WHERE expires<=?').run(now);
    if (limit.get('ip|' + source + '|' + window, (window + 1) * 60).hits > 60) return error(429, 'rate_limited');
    const exists = db.prepare('SELECT 1 FROM protected_widget_chunks_v8 WHERE generation=? LIMIT 1');
    if (!/^[0-9a-f]{16}$/.test(generation) || !exists.get(generation)) return error(404, 'not_found');
    const wireFormat = db.prepare('SELECT format FROM widget_wire_formats WHERE generation=?').get(generation)?.format ?? '';
    if (format !== wireFormat) return error(426, 'resource_format_mismatch');
    if (!salt && !nonce && limit.get('gen|' + generation + '|' + window, (window + 1) * 60).hits > 600) {
        return error(429, 'rate_limited');
    }
    const compatible = (!salt && !nonce && algorithm === 'sha256') || /^s[0-9a-f]{64}$/.test(salt);
    if (compatible && !db.prepare('SELECT sha256_compat FROM pow_compatibility WHERE id=1').get().sha256_compat) {
        return error(403, 'browser_update_required');
    }
    if (!salt && !nonce) {
        const issued = (algorithm === 'sha256' ? 's' : '') + randomBytes(32).toString('hex');
        const work = algorithm === 'sha256' ? 20000 : 10000;
        const lifetime = algorithm === 'sha256' ? 120 : 60;
        if (!db.prepare(`INSERT INTO widget_delivery SELECT ?,?,? WHERE
            (SELECT count(*) FROM widget_delivery WHERE expires>?) < 4096`).run(issued, generation, now + lifetime, now).changes) {
            return error(429, 'rate_limited');
        }
        db.prepare('INSERT INTO widget_ticket_source VALUES(?,?,?)').run(issued, source, now + lifetime);
        db.prepare('DELETE FROM widget_delivery WHERE expires<=?').run(now);
        return {status: 428, body: {salt: issued, work}};
    }
    if (!/^s?[0-9a-f]{64}$/.test(salt) ||
        !db.prepare(`DELETE FROM widget_delivery WHERE salt=? AND generation=? AND expires>?
            AND EXISTS (SELECT 1 FROM widget_ticket_source WHERE widget_ticket_source.salt=widget_delivery.salt AND source=? AND expires>?)
            RETURNING salt`).get(salt, generation, now, source, now) ||
        !verify(salt, nonce, salt.startsWith('s') ? 20000 : 10000)) return error(403, 'invalid_proof');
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
module.exports = {delivery};
