const {readFileSync, writeFileSync, renameSync, rmSync, mkdirSync} = require('node:fs');
const path = require('node:path');
const {createCipheriv, createHash, generateKeyPairSync, randomBytes, randomInt} = require('node:crypto');
const {obfuscate} = require('javascript-obfuscator');
const {minify_sync: minify} = require('terser');
const {build: split} = require('./split_captcha');
const {renameBindings, bindingPattern} = require('./rename_captcha');
const notice = '/*! DinoWebCaptcha | Copyright (c) 2026 DinoCaptcha contributors | Noncommercial license | See LICENSE and widget.src.js */';
const {targetBytes} = require('./size-profile.json');

function buildWidget(generation = randomBytes(8).toString('hex'), profile = 'original') {
    const {publicKey, privateKey} = generateKeyPairSync('ec', {
        namedCurve: 'prime256v1', publicKeyEncoding: {format: 'der', type: 'spki'},
        privateKeyEncoding: {format: 'pem', type: 'pkcs8'},
    });
    const first = parseInt(generation.slice(0, 2), 16) & 7;
    const other = parseInt(generation.slice(2, 4), 16) % 7;
    const profiles = [first, other + Number(other >= first)];
    const core = readFileSync(path.join(__dirname, 'hashwx-core.cjs'), 'utf8').split("if (typeof module")[0];
    const solver = readFileSync(path.join(__dirname, 'hashwx-solver.js'), 'utf8');
    const raw = readFileSync(path.join(__dirname, 'widget.src.js'), 'utf8')
        .replace('/* DINO_HASHWX_CORE */', () => core)
        .replace('/* DINO_HASHWX_SOLVER */', () => solver)
        .replace('DINO_TRANSPORT_PUBLIC_KEY', JSON.stringify(publicKey.toString('base64')))
        .replace('DINO_MESSAGE_LAYERS', JSON.stringify(profiles.map((id, index) => [
            id, id & 2 ? 'SHA-512' : 'SHA-256', id & 1 ? 32 : 16, Boolean(id & 4),
            parseInt(generation.slice(4 + 2 * index, 6 + 2 * index), 16) % 6,
        ])));
    const names = new Map();
    const used = new Set();
    const source = raw.replace(/__MN_\w+__/g, name => {
        if (!names.has(name)) {
            let candidate;
            do { candidate = '_m' + randomBytes(5).toString('hex'); }
            while (raw.includes(candidate) || used.has(candidate));
            used.add(candidate);
            names.set(name, candidate);
        }
        return names.get(name);
    });
    const count = randomInt(5, 9);
    const keys = {};
    while (Object.keys(keys).length < count) keys['b' + randomBytes(6).toString('hex')] = randomBytes(16).toString('hex');
    const seed = randomBytes(16);
    const key = createHash('sha256').update(seed).digest();
    const chunks = Object.create(null);
    const blocks = Object.entries(split({sources: {widget: source}, keys, light: profile === 'light'})).map(([id, {code}]) => {
        const iv = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', key, iv);
        const data = Buffer.concat([iv, cipher.update(code), cipher.final(), cipher.getAuthTag()]);
        chunks[id] = notice + '\n' + '"use strict";\n' + JSON.stringify(data.toString('base64')) + ';\n';
        return {id, hash: createHash('sha256').update(code).digest('hex')};
    });
    for (let i = blocks.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [blocks[i], blocks[j]] = [blocks[j], blocks[i]];
    }

    const loader = readFileSync(path.join(__dirname, 'widget-loader.js'), 'utf8').replace('/* DINO_HASHWX_CORE */', () => core)
        .replace('/* DINO_HASHWX_SOLVER */', () => solver);
    const compact = minify(loader, {mangle: false}).code;
    const compiled = obfuscate(renameBindings(compact, [], 1), {
        compact: true, identifierNamesGenerator: 'mangled', identifiersPrefix: '_dinoLoader', renameGlobals: false,
        reservedNames: [bindingPattern],
        stringArray: true, stringArrayEncoding: [], stringArrayThreshold: 0.1,
        controlFlowFlattening: profile === 'original', controlFlowFlatteningThreshold: 0.05,
        deadCodeInjection: false, selfDefending: true, debugProtection: false
    }).getObfuscatedCode();
    const marker = /\bDINO_WIDGET_GENERATION\b/g;
    if ((compiled.match(marker) || []).length !== 1) throw new Error('Invalid widget loader');
    const output = notice + '\n' +
        compiled.replace(marker, () => JSON.stringify({key: seed.toString('hex'), blocks, generation})) + '\n';
    const size = Object.values(chunks).reduce((total, chunk) => total + Buffer.byteLength(chunk), Buffer.byteLength(output));
    if (size > targetBytes) throw new Error(`The loader and JS chunks exceed ${targetBytes} bytes in total`);
    return {output, chunks, generation, count, size, privateKey};
}

if (require.main === module) {
    const {output, chunks, generation, count, size} = buildWidget();
    const directory = path.join(__dirname, '../var/widget-build');
    const parts = path.join(directory, 'widget-chunks', generation);
    mkdirSync(parts, {recursive: true});
    for (const [id, source] of Object.entries(chunks)) writeFileSync(path.join(parts, id + '.js'), source, {flag: 'wx'});
    const target = path.join(directory, 'load.js');
    const temporary = target + '.' + randomBytes(6).toString('hex') + '.tmp';
    try {
        writeFileSync(temporary, output, {flag: 'wx'});
        renameSync(temporary, target);
        console.log(`Built ${count} blocks, ${size} bytes (target: ${targetBytes}).`);
    } finally {
        rmSync(temporary, {force: true});
    }
}

module.exports = {buildWidget};
