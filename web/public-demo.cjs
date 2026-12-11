'use strict';

const {readFileSync} = require('node:fs');
const {join} = require('node:path');

const files = new Map([
    ['/', ['demo/home.html', 'text/html; charset=utf-8']],
    ['/demo.html', ['demo/index.html', 'text/html; charset=utf-8']],
    ['/demo.css', ['demo/demo.css', 'text/css; charset=utf-8']],
    ['/demo.js', ['demo/demo.js', 'application/javascript; charset=utf-8']],
    ['/LICENSE', ['LICENSE', 'text/plain; charset=utf-8']],
]);

function publicDemo(db, path) {
    const entry = files.get(path);
    if (!entry) return null;
    const [file, contentType] = entry;
    const enabled = Boolean(db.prepare('SELECT enabled FROM demo_settings WHERE id=1').get()?.enabled);
    if (!enabled && (path === '/demo.html' || path === '/demo.js')) {
        return {status: 404, contentType: 'text/plain; charset=utf-8', body: '演示未启用'};
    }
    const html = readFileSync(join(__dirname, '..', file), 'utf8');
    const body = path === '/' ? html.replace('<!-- DINO_OPTIONAL_DEMO -->', enabled ? '<p><a href="demo.html">在线演示</a></p>' : '') : html;
    return {status: 200, contentType, body};
}

module.exports = {publicDemo};
