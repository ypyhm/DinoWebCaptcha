'use strict';

const {execFile} = require('node:child_process');
const {join} = require('node:path');
const {promisify} = require('node:util');
let build;

async function loadWidget(db, database) {
    const cached = db.prepare('SELECT widget FROM available_widget_v8').get();
    if (cached && db.prepare(`SELECT 1 FROM current_widget_v8_split WHERE EXISTS (
        SELECT 1 FROM js_generations JOIN widget_wire_formats ON widget_wire_formats.generation=js_generations.id
        WHERE retired IS NULL)`).get()) return cached.widget;
    build ??= promisify(execFile)(process.execPath, [join(__dirname,'generations.cjs'),database],
        {timeout: 45000, maxBuffer: 350000, windowsHide: true})
        .then(({stdout}) => stdout)
        .finally(() => { build = undefined; });
    if (cached) {
        void build.catch(error => console.error('Widget prebuild failed:', error.code ?? error.name));
        return cached.widget;
    }
    return build;
}
module.exports = {loadWidget};
