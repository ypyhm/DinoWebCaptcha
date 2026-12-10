'use strict';

const {createServer} = require('node:http');
const {verify} = require('./hashwx.cjs');
const port = Number(process.env.DINO_POW_PORT || 8787);
let db;
let delivery;
if (process.env.DINO_DB) {
    const {DatabaseSync} = require('node:sqlite');
    const {readFileSync} = require('node:fs');
    db = new DatabaseSync(process.env.DINO_DB);
    db.exec('PRAGMA busy_timeout=4000');
    db.exec(readFileSync(require('node:path').join(__dirname, '../shared/schema.sql'), 'utf8'));
    ({delivery} = require('./delivery.cjs'));
}

function reply(response, status, body) {
    response.writeHead(status, {'Content-Type': 'application/json', 'Cache-Control': 'no-store'});
    response.end(JSON.stringify(body));
}

const server = createServer((request, response) => {
    if (request.method !== 'GET' || request.url.length > 512) return reply(response, 400, {});
    const url = new URL(request.url, 'http://127.0.0.1');
    try {
        if (url.pathname === '/verify') {
            const {salt, nonce, work} = Object.fromEntries(url.searchParams);
            return reply(response, 200, {valid: verify(salt ?? '', nonce, Number(work))});
        }
        if (url.pathname === '/bundle' && db) {
            const query = url.searchParams;
            const result = delivery(db, query.get('generation') ?? '', query.get('salt') ?? '',
                query.get('nonce') ?? '', query.get('algorithm') ?? '');
            return reply(response, result.status, result.body);
        }
        return reply(response, 404, {});
    } catch {
        return reply(response, 503, {error: 'unavailable'});
    }
});

server.requestTimeout = 5000;
server.maxConnections = 128;
server.listen(port, '127.0.0.1', () => console.log('PoW service ready on port ' + port));
