'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {runInNewContext} = require('node:vm');

function element() {
    const listeners = new Map();
    const attributes = {};
    return {
        children: [],
        append(...nodes) { this.children.push(...nodes); },
        replaceChildren(...nodes) { this.children = nodes; },
        addEventListener(name, listener) { listeners.set(name, listener); },
        click() { return listeners.get('click')?.(); },
        remove() {},
        setAttribute(name, value) { attributes[name] = value; },
        getAttribute(name) { return attributes[name]; },
        removeAttribute(name) { delete attributes[name]; },
    };
}

function fixture(code) {
    const timers = new Map();
    let timerId = 0;
    let requests = 0;
    const runtime = {script:'https://example.com/load.js', parts:{}};
    runInNewContext(readFileSync(join(__dirname, '../web/widget.src.js'), 'utf8'), {
        URL, AbortController, Uint8Array, atob, crypto: {subtle:{}}, location: {origin:'https://example.com'},
        document: {createElement: element, baseURI:'https://example.com/'},
        window: {__DINO_OSS_RUNTIME__:runtime, isSecureContext:true},
        setTimeout(callback, delay) { assert.equal(delay, 1500); timers.set(++timerId, callback); return timerId; },
        clearTimeout(id) { timers.delete(id); },
    });
    runtime.parts.widget.methods.__MN_init__ = async () => {
        requests++;
        throw Object.assign(new Error(code), {code});
    };
    const container = element();
    const handle = runtime.boot(container,{siteKey:'fixture'});
    const content = container.children[0].children[1];
    return {handle, content, timers, requests: () => requests};
}

async function check() {
    const retry = fixture('challenge_unavailable');
    await retry.handle.reset();
    assert.equal(retry.timers.size, 1);
    assert.match(retry.content.children[0].textContent, /即将自动换题/);
    await retry.timers.values().next().value();
    await Promise.resolve();
    assert.equal(retry.requests(), 2);
    assert.equal(retry.timers.size, 0);
    await retry.handle.reset();
    assert.equal(retry.timers.size, 1);
    await retry.content.children[1].children[1].click();
    assert.equal(retry.timers.size, 0);
    assert.equal(retry.content.children[0].getAttribute('data-dino-part'), 'trigger');
    await retry.handle.reset();
    retry.handle.destroy();
    assert.equal(retry.timers.size, 0);
    for (const failure of ['rate_limited', 'generation_expired', 'site_not_allowed']) {
        const stopped = fixture(failure);
        await stopped.handle.reset();
        assert.equal(stopped.timers.size, 0);
    }
    console.log('Auto retry runs once and stops on close, destroy or terminal errors.');
}
check().catch(error => { console.error(error); process.exitCode = 1; });
