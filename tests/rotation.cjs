'use strict';

const assert = require('node:assert/strict');
const {spawn, execFileSync} = require('node:child_process');
const {once} = require('node:events');
const {mkdtempSync, readFileSync, rmSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join} = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const test = require('node:test');
const {setTimeout: delay} = require('node:timers/promises');

const root = join(__dirname, '..');
const schema = readFileSync(join(root, 'shared/schema.sql'), 'utf8');
const migration = readFileSync(join(root, 'shared/migrate-settings.sql'), 'utf8');
const tool = join(root, 'web/generations.cjs');
const now = () => Math.floor(Date.now() / 1000);

test('legacy configuration migrates into typed SQLite columns', () => {
    const db = new DatabaseSync(':memory:');
    try {
        db.exec(`
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO settings VALUES ('rotation_minutes','20'), ('lead_minutes','7'),
                ('success_limit','300'), ('obfuscation','light');
        `);
        db.exec(schema);
        db.exec(migration);
        const config = db.prepare('SELECT * FROM configuration').get();
        assert.equal(config.lead_minutes, 7);
        assert.equal(config.success_limit, 300);
        assert.equal(config.ip_limit, 90);
        assert.equal(config.obfuscation, 'light');
        assert.equal(config.rotation_request, 1);
        assert.throws(() => db.exec('UPDATE configuration SET lead_minutes=20'), /CHECK constraint/);
        assert.equal(db.prepare("SELECT name FROM sqlite_schema WHERE name='settings'").get(), undefined);
    } finally {
        db.close();
    }
});

test('background worker rotates without a widget request', {timeout: 90000}, async () => {
    const directory = mkdtempSync(join(tmpdir(), 'dino-rotation-'));
    const path = join(directory, 'test.sqlite');
    const db = new DatabaseSync(path);
    let worker;
    try {
        db.exec(schema);
        db.exec("UPDATE configuration SET obfuscation='light', success_limit=2");
        const active = db.prepare('SELECT id,successes FROM js_generations WHERE retired IS NULL');
        execFileSync(process.execPath, [tool, path, '--once'], {timeout: 45000});
        const first = active.get();
        assert.ok(first);
        db.prepare('UPDATE js_generations SET successes=2 WHERE id=?').run(first.id);
        worker = spawn(process.execPath, [tool, path, '--watch'], {stdio: 'inherit'});
        const end = Date.now() + 35000;
        while (active.get()?.id === first.id && Date.now() < end && worker.exitCode === null) await delay(200);
        assert.notEqual(active.get()?.id, first.id);
        assert.equal(active.get().successes, 0);
        const formatFor = db.prepare('SELECT format FROM widget_wire_formats WHERE generation=?');
        assert.match(formatFor.get(first.id).format, /^f[a-f0-9]{24}$/);
        assert.notEqual(formatFor.get(active.get().id).format, formatFor.get(first.id).format);
        assert.ok(db.prepare('SELECT retired FROM js_generations WHERE id=?').get(first.id).retired > now());
        assert.ok(db.prepare('SELECT count(*) n FROM protected_widget_chunks_v8 WHERE generation=?').get(first.id).n > 0);
    } finally {
        if (worker && worker.exitCode === null) {
            const stopped = once(worker, 'exit');
            worker.kill();
            await stopped;
        }
        db.close();
        rmSync(directory, {recursive: true, force: true});
    }
});
