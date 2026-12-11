'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {runInNewContext} = require('node:vm');

const db = new DatabaseSync(':memory:');
const sql = name => readFileSync(join(__dirname, '../shared', name + '.sql'), 'utf8');
db.exec(sql('schema'));
const risk = db.prepare(sql('behavior-risk'));
const claim = db.prepare(sql('behavior-claim'));
const learn = db.prepare(sql('behavior-learn'));
const learnMotion = db.prepare(sql('behavior-motion-learn'));
const now = Math.floor(Date.now() / 1000);
const ttl = now + 180;
db.prepare('INSERT INTO challenge_scope_v9 VALUES(?,?,?,?,?,?,?)').run('a', 'shop', 'verify', 'https://example.com', 'shop', '', ttl);
db.prepare('INSERT INTO hashwx_gates VALUES(?,?,?,?,?,?,?)').run('a', 'mark', 'salt', 10, 'source', 'device', ttl);
const setTime = db.prepare(`INSERT OR REPLACE INTO challenge_timing
    VALUES('a',CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)-?,?)`);
const sample = {v: 1, input: 'mouse', first_ms: 1000, elapsed: 4000, trusted: 6, synthetic: 0, min_gap: 100, max_gap: 350};
const testRisk = (data, ms = 4500, mode = 'slider', source = 'source') => {
    setTime.run(ms, ttl);
    return risk.get('a', JSON.stringify(data), source, now, mode);
};
assert.equal(testRisk(sample).train, 1);
assert.equal(testRisk(sample, 4500, 'slider', 'new-source').train, 0);
assert.equal(testRisk({...sample, synthetic: 1}).train, 0);
assert.equal(testRisk({...sample, first_ms: undefined}).train, 0);
assert.equal(testRisk({...sample, elapsed: 5000}, 4500).train, 0);
const linear = Array.from({length: 12}, () => [32, 25, 0]);
const natural = [[34, 16, 1],[44, 43, 3],[36, 50, -2],[125, 7, 0],[31, 42, 1],[34, 60, 0],
    [44,-12, 0],[29, 28, 1],[46, 24, 0],[32,12, -2]];
assert.equal(testRisk({...sample,stroke:linear}).train, 0);
assert.equal(testRisk({...sample,stroke:linear}).score, 0);
assert.equal(testRisk({...sample,stroke:natural}).train, 1);
assert.equal(testRisk({...sample,stroke:linear,input:'touch'}).train, 1);
assert.equal(testRisk({...sample,stroke:[...linear.slice(1),'invalid']}).train, 1);
assert.equal(testRisk({...sample,first_ms:60,elapsed:120,stroke:linear},600).score,2);
const naturalProfile = testRisk({...sample, stroke:natural}).motion_sample;
const expectedProfile = {speed_variation:0.290028432772, pause_ratio:0.1, retrace_ratio:0.078947368421, vertical_ratio:0.032894736842};
const features = JSON.parse(naturalProfile);
assert.deepEqual(Object.keys(features), Object.keys(expectedProfile));
for (const [metric, value] of Object.entries(expectedProfile)) assert.ok(Math.abs(features[metric] - value) < 1e-10, metric);
assert.equal(testRisk({...sample, stroke:natural, input:'touch'}).motion_sample, '{}');
for (const badStep of [[32, true, 0], [32, -9223372036854776000, 0], [32, {}, 0]]) {
    assert.equal(testRisk({...sample, stroke:[...natural.slice(1), badStep]}).motion_sample, '{}');
}
const zigzag = Array.from({length: 10}, (_, i) => [120, i % 2 ? -20 : 20, 35]);
for (let i = 0; i < 32; i++) learnMotion.run('a', 'slider', naturalProfile, now);
assert.equal(db.prepare('SELECT min(samples) AS n FROM behavior_motion_models').get().n, 32);
assert.equal(testRisk({...sample, stroke:zigzag}).motion_sample, '{}');
assert.equal(testRisk({...sample, stroke:zigzag}).score, 0);
assert.notEqual(testRisk({...sample, stroke:zigzag}, 4500, 'slider-v2').motion_sample, '{}');
db.exec("UPDATE challenge_scope_v9 SET site_key='another-shop'");
assert.notEqual(testRisk({...sample, stroke:zigzag}).motion_sample, '{}');
db.exec("UPDATE challenge_scope_v9 SET site_key='shop'");
db.exec("INSERT INTO reputation VALUES ('source',12,unixepoch()+60)");
assert.equal(testRisk({...sample, stroke:zigzag}, 4500, 'slider', 'new-source').score, 1);
db.exec("DELETE FROM reputation");
db.prepare('UPDATE behavior_motion_models SET expires=?').run(now);
assert.notEqual(testRisk({...sample, stroke:zigzag}).motion_sample, '{}');
learnMotion.run('a', 'slider', naturalProfile, now);
assert.equal(db.prepare('SELECT max(samples) AS n FROM behavior_motion_models').get().n, 1);
assert.equal(claim.run('a', 'slider', 'mouse', now).changes, 1);
assert.equal(claim.run('a', 'slider', 'mouse', now + 1).changes, 0);
db.exec("UPDATE hashwx_gates SET device='other-device'");
assert.equal(claim.run('a', 'slider', 'mouse', now + 1).changes, 0);
db.exec("UPDATE hashwx_gates SET device='device', source='secondary'");
assert.equal(claim.run('a', 'slider', 'mouse', now + 601).changes, 0);
db.exec("UPDATE hashwx_gates SET source='source'");
assert.equal(claim.run('a', 'curve', 'mouse', now + 1).changes, 1);
learn.run('a', 'slider', 'mouse', 4000, 1000, now);
const fast = {...sample, first_ms: 80, elapsed: 300};
assert.equal(testRisk(fast, 550).score, 0);
db.exec('UPDATE behavior_models SET samples=32, elapsed_deviation=150, first_deviation=90');
assert.equal(testRisk(fast, 550).score, 2);
assert.equal(testRisk({...fast,stroke:linear}, 550).score, 3);
assert.equal(testRisk(fast, 550).retry, 0);
assert.equal(testRisk(fast, 550, 'curve').score, 0);
assert.equal(testRisk({...fast,input:'touch'}, 550).score, 0);
db.exec("UPDATE challenge_scope_v9 SET site_key='another-shop'");
assert.equal(testRisk(fast, 550).score, 0);
db.exec("UPDATE challenge_scope_v9 SET site_key='shop'");
db.exec('UPDATE behavior_policy SET mode=1');
assert.equal(testRisk(fast, 550).penalty, 0);
assert.equal(testRisk(sample).train, 1);
db.exec('UPDATE behavior_policy SET mode=2');
db.exec("INSERT INTO behavior_bursts VALUES ('device',3,unixepoch()+60)");
db.exec("INSERT INTO reputation VALUES ('source',12,unixepoch()+60)");
assert.equal(testRisk(fast, 550, 'slider', 'new-source').retry, 1);
db.exec('DELETE FROM behavior_bursts; DELETE FROM reputation');
learn.run('a', 'slider', 'mouse', 19000, 18000, now + 1);
const model = db.prepare('SELECT * FROM behavior_models').get();
assert.equal(model.samples, 33);
assert.equal(model.elapsed_center, 4030);
assert.equal(model.first_center, 1018);
db.prepare('UPDATE behavior_models SET updated=?').run(now - 172800);
assert.equal(testRisk(fast, 550).score, 0);
learn.run('a', 'slider', 'mouse', 3000, 700, now);
assert.equal(db.prepare('SELECT samples FROM behavior_models').get().samples, 1);
db.exec('UPDATE behavior_policy SET mode=0');
assert.equal(testRisk(sample).train, 0);
db.close();
const runtime = {script:'https://example.com/load.js',parts:{}};
let clock = 0;
runInNewContext(readFileSync(join(__dirname, '../web/widget.src.js'), 'utf8'), {
    URL, window: {__DINO_OSS_RUNTIME__:runtime}, performance: {now: () => clock},
});
function capture(length, pointerType = 'mouse') {
    const handlers = new Map();
    const control = {getBoundingClientRect: () => ({width:256}), addEventListener: (name, call) => handlers.set(name, call)};
    const behavior = runtime.parts.widget.methods.__MN_behavior__(true);
    behavior.ready();
    behavior.bind(control,'input',()=>{});
    const emit = (name, x) => handlers.get(name)({isTrusted:true,pointerId:1,pointerType,buttons:1,clientX:x,clientY:2});
    emit('pointerdown',0);
    for (let i=1;i<=length;i++) { clock+=32; emit('pointermove',i*8); }
    emit('input',length*8);
    emit('pointerup',length*8);
    return behavior.report();
}
assert.equal(capture(12).stroke.length,12);
assert.equal(capture(12).stroke[0].join(','),'32,32,0');
assert.equal(capture(29).stroke,undefined);
assert.equal(capture(12,'touch').stroke,undefined);
console.log('Dynamic behavior model passed warmup, eligibility, calibration, isolation, expiry and enforcement checks.');
