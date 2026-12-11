const assert = require('node:assert/strict');
const {createDecipheriv, createHash} = require('node:crypto');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {runInNewContext, Script} = require('node:vm');
const {targetBytes} = require('../web/size-profile.json');

const root = join(__dirname, '../var/widget-build');
const asset = readFileSync(join(root, 'load.js'), 'utf8');
assert.match(asset, /^\/\*! DinoWebCaptcha .*Copyright/);
const manifest = /\{"key":"[a-f0-9]{32}","blocks":\[.*?\],"generation":"[a-f0-9]{16}","format":"f[a-f0-9]{24}"\}/.exec(asset);
assert.ok(manifest);
assert.doesNotMatch(asset, /\/\* Size alignment|[ \t]{1000,}/);
const {key, blocks, generation} = JSON.parse(manifest[0]);
const sha256 = data => createHash('sha256').update(data).digest('hex');
const aes = Buffer.from(sha256(Buffer.from(key, 'hex')), 'hex');
assert.ok(blocks.length >= 3 && blocks.length <= 5);
const ids = new Set(blocks.map(({id}) => id));
assert.equal(ids.size, blocks.length);
const registrations = new Map();
let size = Buffer.byteLength(asset);
const window = {
    __DINO_REGISTER_PART__(id, payload, peer, hash) {
        assert.ok(ids.has(id) && !registrations.has(id));
        registrations.set(id, {payload, peer, hash});
    }
};
for (const block of blocks) {
    assert.equal(block.data, undefined);
    const file = readFileSync(join(root, 'widget-chunks', generation, block.id + '.js'), 'utf8');
    size += Buffer.byteLength(file);
    assert.match(file, /^\/\*! DinoWebCaptcha .*Copyright/);
    const encoded = /^"use strict";\n"([A-Za-z0-9+/]+={0,2})";\n$/.exec(file.slice(file.indexOf('\n') + 1));
    assert.ok(encoded);
    const encrypted = Buffer.from(encoded[1], 'base64');
    const decipher = createDecipheriv('aes-256-gcm', aes, encrypted.subarray(0, 12));
    decipher.setAuthTag(encrypted.subarray(-16));
    const code = Buffer.concat([decipher.update(encrypted.subarray(12, -16)), decipher.final()]).toString();
    assert.equal(sha256(code), block.hash);
    runInNewContext(code, {window}, {timeout: 1000});
}

const seen = new Set();
const groups = [];
let shell;
let id = blocks[0].id;
for (const _ of blocks) {
    assert.ok(!seen.has(id));
    seen.add(id);
    const {peer, hash, payload} = registrations.get(id);
    assert.equal(sha256(registrations.get(peer).payload), hash);
    const parsed = JSON.parse(payload);
    assert.equal(typeof parsed.groups.widget, 'string');
    groups.push(parsed.groups.widget);
    if (parsed.shells.widget) {
        assert.equal(shell, undefined);
        shell = parsed.shells.widget;
    }
    id = peer;
}
assert.equal(id, blocks[0].id);
assert.ok(shell);
const assembled = shell[0] + '{' + groups.join(',\n') + '}' + shell[1];
assert.doesNotMatch(assembled, /DINO_MESSAGE_LAYERS|DINO_TRANSPORT_PUBLIC_KEY|DINO_HASHWX_CORE|BEGIN PRIVATE KEY/);
assert.doesNotThrow(() => new Script(assembled));
assert.ok(size <= targetBytes);

async function verifyInitialization() {
    const element = () => ({
        style: {}, setAttribute() {}, removeAttribute() {},
        append(...children) { this.children = [...(this.children || []), ...children]; },
        replaceChildren(...children) { this.children = children; },
        getContext() { return null; }, addEventListener() {},
    });
    const root = {...element(), replaceChildren(child) { this.panel = child; }};
    const document = {createElement: element, baseURI: 'https://captcha.example/'};
    const runtime = {parts: {}, script: 'https://captcha.example/load.js', generation, sha256Pow: true};
    const browser = {__DINO_OSS_RUNTIME__: runtime, isSecureContext: true};
    let request;
    runInNewContext(assembled, {window: browser, document, crypto, URL, Uint8Array, TextEncoder, TextDecoder, AbortController,
        atob, btoa, location: new URL(document.baseURI), navigator: {userAgent: 'Test', platform: 'Test', language: 'en'}, screen: {},
        async fetch(url, options) {
            request = [url.href, JSON.parse(options.body)];
            return {ok: false, json: async () => ({error: 'invalid_site_context'})};
        }}, {timeout: 1000});
    await runtime.boot(root, {siteKey: "fixture"}).reset();
    const brand = root.panel.children.find(item => item.textContent === 'Dino');
    assert.equal(brand?.href, 'https://github.com/ypyhm/DinoWebCaptcha');
    assert.ok(request, `Built widget did not initialize: ${root.panel.children?.[0]?.textContent}`);
    const [url, packet] = request;
    assert.equal(url, 'https://captcha.example/api/init');
    assert.equal(packet.generation, generation);
    assert.equal(packet.v, 9);
    assert.equal(Buffer.from(packet.iv, 'base64').length, 12);
    assert.ok(Buffer.from(packet.client, 'base64').length > 50);
    assert.ok(Buffer.from(packet.data, 'base64').length > 100);
}

verifyInitialization().then(() => {
    console.log(`Verified loader, ${blocks.length} encrypted JS files (${size} bytes total), and built-widget initialization.`);
}).catch(error => {
    console.error(error);
    process.exitCode = 1;
});
