'use strict';

const {modes} = require('../shared/protocol.json');
const lifetime = 172800;
const format = 'dinowebcaptcha.behavior-model';
const inputs = new Set(['mouse', 'touch', 'pen', 'keyboard', 'assistive']);
const motionModes = new Set(['slider', 'slider-v2', 'curve']);
const minimum = new Map([['speed_variation', .06], ['pause_ratio', .08], ['retrace_ratio', .03], ['vertical_ratio', .03]]);
const invalid = message => Object.assign(new Error(message), {status: 400});
const secs = () => Math.floor(Date.now() / 1000);
const bounded = (n, low, high) => Number.isFinite(n) && n >= low && n <= high;
const modelState = db => db.prepare('SELECT frozen_at FROM behavior_model_settings WHERE id=1').get().frozen_at;

function transaction(db, update) {
    db.exec('BEGIN IMMEDIATE');
    try {
        const result = update();
        db.exec('COMMIT');
        return result;
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}

function setFrozen(db, frozen) {
    if (typeof frozen !== 'boolean') throw invalid('无效的模型更新状态');
    return transaction(db, () => {
        const before = modelState(db);
        const now = secs();
        if (frozen === (before !== null)) return before;
        if (!frozen) {
            const elapsed = Math.max(0, now - before);
            db.prepare('UPDATE behavior_models SET updated=updated+? WHERE updated>?').run(elapsed, before-lifetime);
            db.prepare('UPDATE behavior_motion_models SET expires=expires+? WHERE expires>?').run(elapsed, before);
        }
        const selected = frozen ? now : null;
        db.prepare('UPDATE behavior_model_settings SET frozen_at=? WHERE id=1').run(selected);
        return selected;
    });
}

function exportModel(db) {
    const clock = modelState(db) ?? secs();
    const cohorts = db.prepare('SELECT * FROM behavior_models WHERE updated>? ORDER BY site_key,challenge_mode,input').all(clock-lifetime);
    const trajectoryCohorts = db.prepare('SELECT * FROM behavior_motion_models WHERE expires>? ORDER BY site_key,challenge_mode,metric').all(clock);
    return {format, version:2, exportedAt:new Date().toISOString(), cohorts, trajectoryCohorts};
}

function importModel(db, model) {
    if (model?.format !== format || ![1, 2].includes(model.version) ||
        !Array.isArray(model.cohorts) || model.cohorts.length > 500 ||
        (model.version === 2 && (!Array.isArray(model.trajectoryCohorts) || model.trajectoryCohorts.length > 2000))) {
        throw invalid('模型文件格式不正确');
    }
    const motion = model.version === 2 ? model.trajectoryCohorts : [];
    if (!model.cohorts.length && !motion.length) throw invalid('模型文件没有可导入的基线');
    return transaction(db, () => {
        const sites = new Set(db.prepare('SELECT site_key FROM captcha_sites').all().map(row => row.site_key));
        const validBase = row => row && sites.has(row.site_key) && modes.includes(row.challenge_mode) &&
            Number.isInteger(row.samples) && bounded(row.samples, 1, 1e6);
        const seen = new Set();
        for (const row of model.cohorts) {
            if (!validBase(row) || !inputs.has(row.input) || !bounded(row.elapsed_center, 450, 20000) ||
                !bounded(row.first_center, 90, 20000) || !bounded(row.elapsed_deviation, 90, 20000) ||
                !bounded(row.first_deviation, 45, 20000)) throw invalid('时间基线无效，确认对应应用已登记');
            const key = JSON.stringify([row.site_key,row.challenge_mode,row.input]);
            if (seen.has(key)) throw invalid('存在重复的时间基线');
            seen.add(key);
        }
        const groups = new Map();
        for (const row of motion) {
            if (!validBase(row) || !motionModes.has(row.challenge_mode) || !minimum.has(row.metric) ||
                !bounded(row.center, 0, 1) || !bounded(row.deviation, minimum.get(row.metric), 1)) {
                throw invalid('轨迹基线无效，确认对应应用已登记');
            }
            const key = JSON.stringify([row.site_key,row.challenge_mode]);
            if (!groups.has(key)) groups.set(key,{samples:row.samples, metrics:new Set()});
            const group = groups.get(key);
            if (group.samples !== row.samples || group.metrics.has(row.metric)) throw invalid('轨迹分组样本数不一致或指标重复');
            group.metrics.add(row.metric);
        }
        for (const group of groups.values()) if (group.metrics.size !== minimum.size) throw invalid('每组轨迹基线必须包含四项指标');
        const clock = modelState(db) ?? secs();
        const timingUpsert = db.prepare('INSERT OR REPLACE INTO behavior_models VALUES(?,?,?,?,?,?,?,?,?)');
        const motionUpsert = db.prepare('INSERT OR REPLACE INTO behavior_motion_models VALUES(?,?,?,?,?,?,?)');
        for (const row of model.cohorts) timingUpsert.run(row.site_key, row.challenge_mode, row.input, row.samples,
            row.elapsed_center, row.elapsed_deviation, row.first_center, row.first_deviation, clock);
        for (const row of motion) motionUpsert.run(row.site_key, row.challenge_mode, row.metric, row.samples,
            row.center, row.deviation, clock+lifetime);
        return {timing:model.cohorts.length, trajectory:groups.size};
    });
}

module.exports = {modelState, setFrozen, exportModel, importModel};
