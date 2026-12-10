'use strict';

const {createHash} = require('node:crypto');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {openHashwx} = require('./hashwx-core.cjs');

const wasmPath = join(__dirname, '../vendor/hashwx/hashwx.wasm');
const limit = 0xffffffffffffffffn;
let engine;
let verifier;

function isNonce(value) {
    return typeof value === 'string' && /^(0|[1-9][0-9]{0,9})$/.test(value) && Number(value) <= 0xffffffff;
}
function context(salt, work) {
    if (!/^[0-9a-f]{64}$/.test(salt) || ![10000, 20000, 40000, 80000, 160000, 320000].includes(work)) {
        throw new Error('Invalid HashWX work parameters');
    }
    engine ??= new WebAssembly.Module(readFileSync(wasmPath));
    const runner = openHashwx(engine);
    const input = Buffer.alloc(40);
    Buffer.from(salt, 'hex').copy(input);
    return {
        prepare(block) {
            input.writeUInt32LE(block, 32);
            return runner.prepare(createHash('sha256').update(input).digest());
        },
        target: limit / BigInt(work),
        close: runner.close,
    };
}

function verify(salt, nonce, work) {
    if (!isNonce(nonce)) return false;
    if (/^s[0-9a-f]{64}$/.test(salt)) {
        if (![10000, 20000, 40000, 80000, 160000, 320000].includes(work)) return false;
        const digest = createHash('sha256').update('dino-pow|' + salt + '|' + nonce).digest();
        return digest.readUInt32BE(0) < Math.floor(4294967296 / work);
    }
    if (!/^[0-9a-f]{64}$/.test(salt) || ![10000,20000,40000,80000,160000,320000].includes(work)) return false;
    engine ??= new WebAssembly.Module(readFileSync(wasmPath));
    verifier ??= openHashwx(engine);
    const seedInput = Buffer.alloc(40);
    Buffer.from(salt, 'hex').copy(seedInput);
    const value = Number(nonce);
    seedInput.writeUInt32LE(Math.floor(value / 65536), 32);
    const seed = createHash('sha256').update(seedInput).digest();
    return verifier.prepare(seed)(value) <= limit / BigInt(work);
}

if (require.main === module) {
    try {
        const [salt, nonce, work] = process.argv.slice(2);
        process.exitCode = verify(salt, nonce, Number(work)) ? 0 : 1;
    } catch (error) {
        console.error(error.message);
        process.exitCode = 2;
    }
}
module.exports = {verify, context, wasmPath};
