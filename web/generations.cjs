'use strict';

const {randomBytes} = require('node:crypto');
const {mkdirSync, readFileSync} = require('node:fs');
const {dirname, join, resolve} = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {DatabaseSync} = require('node:sqlite');

const flags = process.argv.slice(2);
const filename = flags.find(arg => !arg.startsWith('--')) || process.env.DINO_DB;
if (!filename) throw new Error('Set DINO_DB or pass a SQLite filename.');
const file = resolve(filename);
mkdirSync(dirname(file), {recursive: true, mode: 0o700});
const db = new DatabaseSync(file);
db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;');
db.exec(readFileSync(join(__dirname, '../shared/schema.sql'), 'utf8'));
const current = db.prepare(`
    SELECT g.*, EXISTS(SELECT 1 FROM js_chunks c WHERE c.generation=g.id) AS split,
           EXISTS(SELECT 1 FROM widget_protected_generations_v8_split k WHERE k.generation=g.id) AS secured,
           EXISTS(SELECT 1 FROM widget_wire_formats w JOIN widget_protocol_v9 p USING(generation) WHERE w.generation=g.id) AS randomized
    FROM js_generations g WHERE g.retired IS NULL
`);
const readPolicy = db.prepare('SELECT * FROM runtime_policy');
const readChunks = db.prepare('SELECT chunk_count,self_defending,string_calls,flatten_percent FROM chunk_build_settings JOIN obfuscation_settings USING(id) WHERE id=1');
const now = () => Math.floor(Date.now() / 1000);
const due = (row, policy) => !row?.split || !row.secured || !row.randomized || now() >= row.created + policy.lifetime - policy.lead ||
    row.successes >= policy.successes || policy.rotation_request !== policy.rotation_applied;
const usable = (row, policy) => row?.split && row.secured && row.randomized && now() < row.created + policy.lifetime && row.successes < policy.successes;

function rotate() {
    if (!due(current.get(), readPolicy.get())) return;
    const owner = randomBytes(16).toString('hex');
    const lock = db.prepare('INSERT INTO js_build_lock VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET owner=excluded.owner,until=excluded.until WHERE js_build_lock.until<=?');
    if (lock.run(owner, now() + 90, now()).changes !== 1) return;
    try {
        const policy = readPolicy.get();
        if (!due(current.get(), policy)) return;
        const id = randomBytes(8).toString('hex');
        const {output, chunks, format, privateKey} = require('./build.cjs').buildWidget(id, policy.obfuscation, readChunks.get());
        db.exec('BEGIN IMMEDIATE');
        try {
            const time = now();
            const lease = db.prepare('SELECT owner FROM js_build_lock WHERE id=1').get();
            const latest = readPolicy.get();
            if (lease?.owner === owner && latest.rotation_request === policy.rotation_request && due(current.get(), latest)) {
                db.prepare('UPDATE js_generations SET retired=max(created+?,?) WHERE retired IS NULL').run(latest.lifetime, time + latest.grace);
                db.prepare('INSERT INTO js_generations(id,created,widget) VALUES(?,?,?)').run(id, time, output);
                db.prepare('INSERT INTO js_transport_keys_v8 VALUES(?,?)').run(id, privateKey);
                db.prepare('INSERT INTO widget_protected_generations_v8 VALUES(?)').run(id);
                db.prepare('INSERT INTO widget_protected_generations_v8_split VALUES(?)').run(id);
                db.prepare('INSERT INTO widget_wire_formats VALUES(?,?)').run(id, format);
                db.prepare('INSERT INTO widget_protocol_v9 VALUES(?)').run(id);
                const storeChunk = db.prepare('INSERT INTO js_chunks(generation,id,source) VALUES(?,?,?)');
                for (const [name, source] of Object.entries(chunks)) storeChunk.run(id, name, source);
                db.prepare('UPDATE configuration SET rotation_applied=? WHERE id=1').run(policy.rotation_request);
                db.prepare('DELETE FROM js_generations WHERE retired<=?').run(time - 180);
                db.exec('DELETE FROM js_transport_keys_v8 WHERE generation NOT IN (SELECT id FROM js_generations)');
                db.exec('DELETE FROM widget_protected_generations_v8 WHERE generation NOT IN (SELECT id FROM js_generations)');
                db.exec('DELETE FROM widget_protected_generations_v8_split WHERE generation NOT IN (SELECT id FROM js_generations)');
                db.exec('DELETE FROM js_chunks WHERE generation NOT IN (SELECT id FROM js_generations)');
                db.exec('DELETE FROM widget_protocol_v9 WHERE generation NOT IN (SELECT id FROM js_generations)');
                db.exec('DELETE FROM widget_wire_formats WHERE generation NOT IN (SELECT id FROM js_generations)');
            }
            db.exec('COMMIT');
        } catch (error) {
            db.exec('ROLLBACK');
            throw error;
        }
    } finally {
        db.prepare('DELETE FROM js_build_lock WHERE id=1 AND owner=?').run(owner);
    }
}

async function main() {
    if (flags.includes('--watch')) {
        const stopping = new AbortController();
        for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => stopping.abort());
        while (!stopping.signal.aborted) {
            try { rotate(); } catch (error) { console.error('Widget rotation:', error.message); }
            await delay(15000, undefined, {signal: stopping.signal});
        }
    } else if (flags.includes('--once')) {
        rotate();
    } else {
        try { rotate(); } catch (error) {
            if (!usable(current.get(), readPolicy.get())) throw error;
            console.error('Widget rotation retry pending:', error.message);
        }
        for (let i = 0; i <= 120; i++) {
            const row = current.get();
            if (usable(row, readPolicy.get())) {
                process.stdout.write(row.widget);
                return;
            }
            if (i < 120) await delay(250);
        }
        throw new Error('No active widget generation');
    }
}

main().catch(error => {
    if (error.name !== 'AbortError') {
        console.error(error.message);
        process.exitCode = 1;
    }
}).finally(() => db.close());
