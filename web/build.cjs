const {readFileSync, writeFileSync, renameSync, rmSync, mkdirSync} = require('node:fs');
const path = require('node:path');
const {createCipheriv, createHash, generateKeyPairSync, randomBytes, randomInt} = require('node:crypto');
const {obfuscate} = require('javascript-obfuscator');
const {minify_sync: minify} = require('terser');
const {build: split} = require('./split_captcha');
const {renameBindings, bindingPattern} = require('./rename_captcha');
const notice = '/*! DinoWebCaptcha | Copyright (c) 2026 DinoCaptcha contributors | Noncommercial license | See LICENSE and widget.src.js */';
const {targetBytes} = require('./size-profile.json');

function renderMessageCodec(generation) {
    const first = parseInt(generation.slice(0, 2), 16) & 7;
    const second = parseInt(generation.slice(2, 4), 16) % 7;
    const profiles = [first, second + Number(second >= first)];
    const noise = source => {
        const count = randomInt(2, 5);
        const args = Array.from({length: count}, () => {
            const value = randomInt(256);
            return randomInt(2) ? String(value) : 'n=>n^' + value;
        });
        const params = Array.from({length: count}, (_, index) => 'd' + index + randomBytes(3).toString('hex'));
        const slot = randomInt(args.length + 1);
        const result = 'v' + randomBytes(4).toString('hex');
        args.splice(slot, 0, source);
        params.splice(slot, 0, result);
        return '((' + params.join(',') + ')=>' + result + ')(' + args.join(',') + ')';
    };
    const layer = (index, inverse, value, iv) => {
        const profile = profiles[index];
        const config = parseInt(generation.slice(4 + 2 * index, 6 + 2 * index), 16) % 6;
        const configHash = JSON.stringify(['SHA-256', 'SHA-384', 'SHA-512'][config % 3]);
        const suffix = JSON.stringify('|' + index + '|' + profile + '|' + config);
        const root = 'await deriveMessageKey(secret,' + configHash + ',encode(' + JSON.stringify('suite|' + profile + '|') + '+aad))';
        const derivedRoot = config < 3 ? root : 'await deriveMessageKey(' + root + ',' + configHash + ',encode("expand|"+aad))';
        const hash = JSON.stringify(profile & 2 ? 'SHA-512' : 'SHA-256');
        const kdf = noise('async()=>await deriveMessageKey(' + derivedRoot + ',' + hash + ',encode(aad))');
        const input = inverse && (profile & 4) ? 'messageParity(' + value + ',true)' : value;
        const crypt = 'await cryptMessageLayer(' + JSON.stringify(inverse ? 'decrypt' : 'encrypt') + ',' + input + ',' +
            iv + ',encode(aad),' + kdf + ',' + (profile & 1 ? 32 : 16) + ')';
        const output = !inverse && (profile & 4) ? 'messageParity(' + crypt + ',false)' : crypt;
        return 'await (async aad=>' + noise(output) + ')(context+' + suffix + ')';
    };
    const functions = {
        seal: 'async(secret,context,iv,innerIv,bytes)=>' +
            layer(1, false, 'packMessageLayer(innerIv,' + layer(0, false, 'bytes', 'innerIv') + ')', 'iv'),
        open: 'async(secret,context,iv,bytes)=>await (async packed=>' +
            layer(0, true, 'packed.subarray(12)', 'packed.subarray(0,12)') + ')(' + layer(1, true, 'bytes', 'iv') + ')',
        sealItem: 'async(secret,context,iv,bytes)=>' + layer(0, false, 'bytes', 'iv'),
    };
    const entries = Object.entries(functions).map(([name, source]) =>
        name + ':checkMessageFunction(' + source + ',' + JSON.stringify(createHash('sha256').update(source).digest('hex')) + ')');
    return '{' + entries.join(',') + '}';
}

function buildWidget(generation = randomBytes(8).toString('hex'), profile = 'original', options = {}) {
    const format = 'f' + randomBytes(12).toString('hex');
    const {publicKey, privateKey} = generateKeyPairSync('ec', {
        namedCurve: 'prime256v1', publicKeyEncoding: {format: 'der', type: 'spki'},
        privateKeyEncoding: {format: 'pem', type: 'pkcs8'},
    });
    const core = readFileSync(path.join(__dirname, 'hashwx-core.cjs'), 'utf8').split("if (typeof module")[0];
    const solver = readFileSync(path.join(__dirname, 'hashwx-solver.js'), 'utf8');
    const raw = readFileSync(path.join(__dirname, 'widget.src.js'), 'utf8')
        .replace('/* DINO_HASHWX_CORE */', () => core)
        .replace('/* DINO_HASHWX_SOLVER */', () => solver)
        .replace('DINO_ENVIRONMENT_PROBES', JSON.stringify(require('../shared/protocol.json').environment_probes))
        .replace('DINO_TRANSPORT_PUBLIC_KEY', JSON.stringify(publicKey.toString('base64')))
        .replace('/* generation message codec */ null', 'DINO_MESSAGE_CODEC');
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
    const count = options.chunk_count || randomInt(3, 6);
    const keys = {};
    while (Object.keys(keys).length < count) keys['b' + randomBytes(6).toString('hex')] = randomBytes(16).toString('hex');
    const seed = randomBytes(16);
    const key = createHash('sha256').update(seed).digest();
    const chunks = Object.create(null);
    const flattenPercent = options.flatten_percent ?? -1;
    const flatten = flattenPercent >= 0 ? flattenPercent / 100 : profile === 'light' ? 0 : .05;
    const blocks = Object.entries(split({sources: {widget: source}, keys, light: profile === 'light', flattenPercent,
        messageCodec: renderMessageCodec(generation),
        selfDefending: options.self_defending !== 0, stringCalls: options.string_calls !== 0})).map(([id, {code}]) => {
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
        stringArray: true, stringArrayEncoding: [], stringArrayThreshold: profile === 'light' ? .05 : .1,
        controlFlowFlattening: flatten > 0, controlFlowFlatteningThreshold: flatten,
        deadCodeInjection: false, selfDefending: true, debugProtection: false
    }).getObfuscatedCode();
    const marker = /\bDINO_WIDGET_GENERATION\b/g;
    if ((compiled.match(marker) || []).length !== 1) throw new Error('Invalid widget loader');
    const output = notice + '\n' +
        compiled.replace(marker, () => JSON.stringify({key: seed.toString('hex'), blocks, generation, format})) + '\n';
    const size = Object.values(chunks).reduce((total, chunk) => total + Buffer.byteLength(chunk), Buffer.byteLength(output));
    if (size > targetBytes) throw new Error(`The loader and JS chunks exceed ${targetBytes} bytes in total`);
    return {output, chunks, generation, format, count, size, privateKey};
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
