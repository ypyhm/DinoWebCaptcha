'use strict';

const {createServer} = require('node:http');
const {verify} = require('./hashwx.cjs');
const {backgroundFor} = require('./backgrounds.cjs');
const port = Number(process.env.DINO_POW_PORT || 8787);
let db;
let delivery;
let allowLoader;
let loadWidget;
let sitePolicy;
let publicDemo;
if (process.env.DINO_DB) {
    const {DatabaseSync} = require('node:sqlite');
    const {readFileSync} = require('node:fs');
    db = new DatabaseSync(process.env.DINO_DB);
    db.exec('PRAGMA busy_timeout=4000; PRAGMA journal_mode=WAL;');
    db.exec(readFileSync(require('node:path').join(__dirname, '../shared/schema.sql'), 'utf8'));
    ({delivery, allowLoader} = require('./delivery.cjs'));
    ({loadWidget} = require('./loader.cjs'));
    ({sitePolicy} = require('./site-policy.cjs'));
    ({publicDemo} = require('./public-demo.cjs'));
}

function reply(response, status, body) {
    response.writeHead(status, {'Content-Type': 'application/json', 'Cache-Control': 'no-store'});
    response.end(JSON.stringify(body));
}

const server = createServer(async (request, response) => {
    if (request.method !== 'GET' || request.url.length > 2048) return reply(response, 400, {});
    try {
        const url = new URL(request.url, 'http://127.0.0.1');
        if (url.pathname === '/public-demo' && db) {
            const result = publicDemo(db, url.searchParams.get('page'));
            if (!result) return reply(response, 404, {error: 'not_found'});
            response.writeHead(result.status, {'Content-Type': result.contentType, 'Cache-Control': 'no-store'});
            return response.end(result.body);
        }
        if (url.pathname === '/verify') {
            const {salt, nonce, work} = Object.fromEntries(url.searchParams);
            return reply(response, 200, {valid: verify(salt ?? '', nonce, Number(work))});
        }
        if (url.pathname === '/bundle' && db) {
            const query = url.searchParams;
            const result = delivery(db, query.get('generation') ?? '', query.get('salt') ?? '',
                query.get('nonce') ?? '', query.get('algorithm') ?? '', query.get('ip') || '127.0.0.1', query.get('format') ?? '');
            return reply(response, result.status, result.body);
        }
        if (url.pathname === '/loader' && db) {
            if (!allowLoader(db, url.searchParams.get('ip') || '127.0.0.1')) return reply(response, 429, {error: 'rate_limited'});
            const body = loadWidget(db, process.env.DINO_DB);
            if (!body) return reply(response, 503, {error: 'widget_preparing'});
            response.writeHead(200, {'Content-Type': 'application/javascript', 'Cache-Control': 'no-store'});
            return response.end(body);
        }
        if (url.pathname === '/board' && db) {
            const mode = url.searchParams.get('mode');
            const {makeBoard} = await import('../node/boards.mjs');
            const background = backgroundFor(db, url.searchParams.get('challenge'), mode);
            const {scatter, behavior_mode} = db.prepare('SELECT scatter,mode AS behavior_mode FROM runtime_policy CROSS JOIN behavior_policy').get();
            const [board, answer] = makeBoard(mode, background, scatter, url.searchParams.get('scale') === '2' ? 2 : 1);
            return reply(response,200,{board: {...board, behavior_enabled: behavior_mode !== 0},answer});
        }
        if (url.pathname === '/site' && db) {
            const input = JSON.parse(url.searchParams.get('context') ?? '{}');
            return reply(response, 200, sitePolicy(db, input, url.searchParams.get('source')));
        }
        return reply(response, 404, {});
    } catch (error) {
        return reply(response, error.status ?? 503, {error: error.status ? error.message : 'unavailable'});
    }
});

server.requestTimeout = 5000;
server.maxConnections = 128;
server.listen(port, '127.0.0.1', () => console.log('PoW service ready on port ' + port));
