'use strict';

// Work generator for the isolated HTTP contract test's temporary local database.
const {context} = require('../web/hashwx.cjs');
const [salt, work, valid] = process.argv.slice(2);
const runner = context(salt, Number(work));
try {
    for (let block = 0; block < 65536; block++) {
        const run = runner.prepare(block);
        for (let nonce = block * 65536; nonce < (block + 1) * 65536; nonce++) {
            if ((run(nonce) <= runner.target) === (valid === '1')) {
                console.log(String(nonce));
                return;
            }
        }
    }
    throw new Error('No HashWX fixture nonce found');
} finally {
    runner.close();
}
