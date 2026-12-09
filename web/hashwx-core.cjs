// HashWX context shared by the browser solver and the server verifier.
function openHashwx(module) {
    const ex = new WebAssembly.Instance(module).exports;
    ex._initialize();
    const ctx = ex.hashwx_alloc(1);
    if (ctx <= 0) throw new Error('HashWX initialization failed');
    return {
        prepare(seed) {
            new Uint8Array(ex.memory.buffer, ex.hashwx_seed(ctx), 32).set(new Uint8Array(seed));
            ex.hashwx_make(ctx, ex.hashwx_seed(ctx));
            const bytes = new Uint8Array(ex.memory.buffer, ex.hashwx_module(ctx), ex.hashwx_module_size(ctx));
            const run = new WebAssembly.Instance(new WebAssembly.Module(bytes), {env: {memory: ex.memory}}).exports.exec;
            const registers = ex.hashwx_registers(ctx);
            const memory = ex.hashwx_memory(ctx);
            return nonce => {
                ex.hashwx_exec_begin(ctx, BigInt(nonce));
                run(registers, memory);
                return BigInt.asUintN(64, ex.hashwx_exec_final(ctx));
            };
        },
        close() { ex.hashwx_free(ctx); },
    };
}
if (typeof module !== 'undefined') module.exports = {openHashwx};
