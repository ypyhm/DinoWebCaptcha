'use strict';

const {createHash} = require('node:crypto');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {openHashwx} = require('./hashwx-core.cjs');

const wasmPath = join(__dirname, '../vendor/hashwx/hashwx.wasm');
const limit = 0xffffffffffffffffn;
let engine;

function isNonce(value) {
    return typeof value === 'string' && /^(0|[1-9][0-9]{0,9})$/.test(value) && Number(value) <= 0xffffffff;
}
function context(salt, work) {
    if (!/^[0-9a-f]{64}$/.test(salt) || ![10000, 20000, 40000, 80000, 160000].includes(work)) {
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
    const runner = context(salt, work);
    try {
        const value = Number(nonce);
        return runner.prepare(Math.floor(value / 65536))(value) <= runner.target;
    } finally {
        runner.close();
    }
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
