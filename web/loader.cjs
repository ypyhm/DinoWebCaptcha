'use strict';

const {execFile} = require('node:child_process');
const {join} = require('node:path');
const {promisify} = require('node:util');
let build;
let retryAt = 0;

function loadWidget(db, database) {
    const cached = db.prepare(`SELECT g.widget FROM js_generations g
        JOIN widget_protocol_v9 v ON v.generation=g.id CROSS JOIN runtime_policy p
        WHERE coalesce(g.retired,g.created+p.lifetime)>unixepoch()
        ORDER BY (g.retired IS NULL) DESC,g.created DESC LIMIT 1`).get();
    if (cached && db.prepare(`SELECT 1 FROM current_widget_v8_split WHERE EXISTS (
        SELECT 1 FROM js_generations JOIN widget_wire_formats ON widget_wire_formats.generation=js_generations.id
        WHERE retired IS NULL)`).get()) return cached.widget;
    if (!build && Date.now() >= retryAt) {
        build = promisify(execFile)(process.execPath, [join(__dirname,'generations.cjs'),database],
            {timeout: 45000, maxBuffer: 350000, windowsHide: true})
            .catch(error => {
                retryAt = Date.now() + 5000;
                console.error('Widget prebuild failed:', error.code ?? error.name);
            })
            .finally(() => { build = undefined; });
    }
    return cached?.widget;
}
module.exports = {loadWidget};
