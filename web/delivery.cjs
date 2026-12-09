'use strict';

const {randomBytes} = require('node:crypto');
const {DatabaseSync} = require('node:sqlite');
const {verify} = require('./hashwx.cjs');

function delivery(db, generation, salt, nonce) {
    const error = (status, code) => ({status, body: {error: code}});
    if (!/^[0-9a-f]{16}$/.test(generation)) return error(404, 'not_found');
    const now = Math.floor(Date.now() / 1000);
    const exists = db.prepare('SELECT 1 FROM protected_widget_chunks_v5 WHERE generation=? LIMIT 1');
    if (!exists.get(generation)) return error(404, 'not_found');
    if (!salt && !nonce) {
        const issued = randomBytes(32).toString('hex');
        const work = 10000;
        if (!db.prepare(`INSERT INTO widget_delivery SELECT ?,?,? WHERE
            (SELECT count(*) FROM widget_delivery WHERE expires>?) < 4096`).run(issued, generation, now + 60, now).changes) {
            return error(429, 'rate_limited');
        }
        db.prepare('DELETE FROM widget_delivery WHERE expires<=?').run(now);
        return {status: 428, body: {salt: issued, work}};
    }
    if (!/^[0-9a-f]{64}$/.test(salt) ||
        !db.prepare('DELETE FROM widget_delivery WHERE salt=? AND generation=? AND expires>? RETURNING salt').get(salt, generation, now) ||
        !verify(salt, nonce, 10000)) return error(403, 'invalid_proof');
    const rows = db.prepare('SELECT id,source FROM protected_widget_chunks_v5 WHERE generation=?').all(generation);
    if (rows.length < 5 || rows.length > 8) return error(404, 'not_found');
    return {status: 200, body: {chunks: Object.fromEntries(rows.map(row => [row.id, row.source]))}};
}

if (require.main === module) {
    const [file, generation, salt = '', nonce = ''] = process.argv.slice(2);
    const db = new DatabaseSync(file);
    try {
        db.exec('PRAGMA busy_timeout=4000');
        process.stdout.write(JSON.stringify(delivery(db, generation, salt, nonce)));
    } finally { db.close(); }
}
module.exports = {delivery};
