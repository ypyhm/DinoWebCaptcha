let hashwxEngine;
async function canUseHashwx(base, signal) {
    if (typeof WebAssembly !== 'object') return false;
    try {
        const runner = openHashwx(await loadHashwx(base));
        try { runner.prepare(new Uint8Array(32)); } finally { runner.close(); }
        return true;
    } catch (_) {
        signal.throwIfAborted();
        return false;
    }
}

async function solveHashwx(base, gate, signal) {
    if (/^s[0-9a-f]{64}$/.test(gate.salt) && [10000, 20000, 40000, 80000, 160000].includes(gate.work)) {
        const target = Math.floor(4294967296 / gate.work);
        const encoder = new TextEncoder();
        const deadline = performance.now() + 90000;
        for (let index = 0; index < 4294967296; index += 32) {
            signal.throwIfAborted();
            if (performance.now() >= deadline) break;
            const hashes = await Promise.all(Array.from({length: 32}, (_, offset) =>
                crypto.subtle.digest('SHA-256', encoder.encode('dino-pow|' + gate.salt + '|' + (index + offset)))));
            const match = hashes.findIndex(value => new DataView(value).getUint32(0) < target);
            if (match >= 0) return String(index + match);
        }
        throw new Error('工作量校验超时，请重试');
    }
    if (![10000, 20000, 40000, 80000, 160000].includes(gate.work) ||
        !/^[0-9a-f]{64}$/.test(gate.salt)) {
        throw new Error('工作量参数无效，请重试');
    }
    const module = await loadHashwx(base);
    signal.throwIfAborted();
    const runner = openHashwx(module);
    const input = new Uint8Array(40);
    for (let i = 0; i < 32; i++) input[i] = parseInt(gate.salt.slice(i * 2, i * 2 + 2), 16);
    const index = new DataView(input.buffer);
    const target = 0xffffffffffffffffn / BigInt(gate.work);
    const deadline = performance.now() + 90000;
    let slice = performance.now();
    try {
        for (let block = 0; block < 65536; block++) {
            index.setUint32(32, block, true);
            const run = runner.prepare(await crypto.subtle.digest('SHA-256', input));
            const end = (block + 1) * 65536;
            for (let nonce = block * 65536; nonce < end; nonce++) {
                if ((nonce & 511) === 0) {
                    signal.throwIfAborted();
                    if (performance.now() >= deadline) throw new Error('工作量校验超时，请重试');
                    if (performance.now() - slice >= 12) {
                        await new Promise(resolve => setTimeout(resolve, 0));
                        signal.throwIfAborted();
                        slice = performance.now();
                    }
                }
                if (run(nonce) <= target) return String(nonce);
            }
        }
        throw new Error('工作量校验超出范围，请重试');
    } finally {
        runner.close();
    }
}

function loadHashwx(base) {
    hashwxEngine ??= fetch(new URL('hashwx.wasm', base), {redirect: 'error', signal: AbortSignal.timeout(12000)}).then(async response => {
        if (!response.ok) throw new Error('HashWX 引擎加载失败');
        return WebAssembly.compile(await response.arrayBuffer());
    }).catch(error => {
        hashwxEngine = null;
        throw error;
    });
    return hashwxEngine;
}
