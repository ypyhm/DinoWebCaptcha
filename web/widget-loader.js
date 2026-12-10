(function (manifest, script) {
    'use strict';

    /* DINO_HASHWX_CORE */
    /* DINO_HASHWX_SOLVER */
    if (window.DinoCaptcha) return;
    const fail = () => { throw new Error('验证资源完整性校验失败，请刷新页面'); };
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
    const sha256 = async text => hex(await crypto.subtle.digest('SHA-256', encoder.encode(text)));

    function execute(code) {
        return new Promise((resolve, reject) => {
            const url = URL.createObjectURL(new Blob([code], {type: 'application/javascript'}));
            const part = document.createElement('script');
            part.src = url;
            part.async = false;
            function release() {
                part.remove();
                URL.revokeObjectURL(url);
            }
            part.onload = () => { release(); resolve(); };
            part.onerror = () => { release(); reject(new Error('验证分块执行失败')); };
            (document.head || document.documentElement).append(part);
        });
    }

    async function assemble() {
        if (!window.isSecureContext || !crypto.subtle) throw new Error('请通过 HTTPS 加载验证');
        const {blocks, key, format} = manifest;
        const ids = new Set(blocks.map(block => block.id));
        if (blocks.length < 3 || blocks.length > 5 || ids.size !== blocks.length ||
            !/^[a-f0-9]{32}$/.test(key) || !/^[a-f0-9]{16}$/.test(manifest.generation) || !/^f[a-f0-9]{24}$/.test(format)) fail();
        const bytes = Uint8Array.from(key.match(/../g), byte => parseInt(byte, 16));
        const aes = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', bytes), 'AES-GCM', false, ['decrypt']);
        const base = new URL('.', script);
        const url = new URL('widget-chunks/' + manifest.generation + '/bundle', base);
        const signal = AbortSignal.timeout(100000);
        const compatible = !await canUseHashwx(base, signal);
        const headers = {'X-Dino-Format': format};
        if (compatible) headers['X-Dino-Pow'] = 'sha256';
        const challenge = await fetch(url, {redirect: 'error', signal, headers});
        manifest.sha256Pow = compatible;
        if (compatible && challenge.status === 403 && (await challenge.clone().json()).error === 'browser_update_required') {
            throw new Error('请更新浏览器');
        }
        if (challenge.status !== 428) fail();
        const gate = await challenge.json();
        const nonce = await solveHashwx(base, gate, signal);
        const response = await fetch(url, {redirect: 'error', signal, headers: {
            'X-Dino-Salt': gate.salt, 'X-Dino-Nonce': nonce, 'X-Dino-Format': format,
        }});
        if (compatible && response.status === 403 && (await response.clone().json()).error === 'browser_update_required') {
            throw new Error('请更新浏览器');
        }
        if (!response.ok) fail();
        const chunks = (await response.json())[format];
        if (!chunks || Object.keys(chunks).length !== blocks.length) fail();
        const codes = await Promise.all(blocks.map(async block => {
            if (!/^b[a-f0-9]{12}$/.test(block.id) || !/^[a-f0-9]{64}$/.test(block.hash)) fail();
            const data = /^\/\*! DinoWebCaptcha [^\n]*\*\/\n"use strict";\n"([A-Za-z0-9+/]+={0,2})";\n$/.exec(chunks[block.id]);
            if (!data) fail();
            const encrypted = Uint8Array.from(atob(data[1]), char => char.charCodeAt(0));
            const code = decoder.decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: encrypted.slice(0, 12)}, aes, encrypted.slice(12)));
            if (await sha256(code) !== block.hash) fail();
            return code;
        }));

        const registrations = new Map();
        let invalid = false;
        window.__DINO_OSS_PART__ = (id, payload, peer, hash) => {
            if (!ids.has(id) || !ids.has(peer) || id === peer || registrations.has(id) ||
                typeof payload !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) {
                invalid = true;
                return;
            }
            registrations.set(id, {payload, peer, hash});
        };
        try {
            for (const code of codes) {
                await execute('(function(window){\n' + code + '\n})({__DINO_REGISTER_PART__:window.__DINO_OSS_PART__});');
            }
        } finally {
            delete window.__DINO_OSS_PART__;
        }
        if (invalid || registrations.size !== blocks.length) fail();
        const hashes = new Map(await Promise.all(Array.from(registrations, async ([id, part]) =>
            [id, await sha256(part.payload)])));
        const first = blocks[0].id;
        const seen = new Set();
        let id = first;
        let shell;
        const groups = [];
        for (let i = 0; i < blocks.length; i++) {
            const part = registrations.get(id);
            if (!part || seen.has(id) || hashes.get(part.peer) !== part.hash) fail();
            seen.add(id);
            id = part.peer;
            const parsed = JSON.parse(part.payload);
            if (!/^[a-f0-9]{32}$/.test(parsed.key) || typeof parsed.groups?.widget !== 'string') fail();
            groups.push(parsed.groups.widget);
            if (Object.hasOwn(parsed.shells, 'widget')) {
                const value = parsed.shells.widget;
                if (shell || !Array.isArray(value) || value.length !== 2 || value.some(item => typeof item !== 'string')) fail();
                shell = value;
            }
        }
        if (id !== first || !shell) fail();

        const runtime = {parts: {}, script, generation: manifest.generation, sha256Pow: manifest.sha256Pow};
        window.__DINO_OSS_RUNTIME__ = runtime;
        try {
            await execute(shell[0] + '{' + groups.join(',\n') + '}' + shell[1]);
            if (typeof runtime.boot !== 'function') fail();
            return runtime.boot;
        } finally {
            delete window.__DINO_OSS_RUNTIME__;
        }
    }

    const ready = assemble().then(boot => ({boot}), error => ({
        error: ['请通过 HTTPS 加载验证', '请更新浏览器'].includes(error.message) ? error.message : '验证资源加载失败，请刷新页面',
    }));
    const mounts = new WeakMap();
    window.DinoCaptcha = {
        mount(container, options) {
            const target = typeof container === 'string' ? document.querySelector(container) : container;
            if (!target) throw new Error('Captcha container is missing');
            mounts.get(target)?.destroy();
            let destroyed = false;
            let instance;
            const status = document.createElement('p');
            status.setAttribute('role', 'status');
            status.textContent = '正在加载验证…';
            target.replaceChildren(status);
            const mounted = ready.then(({boot, error}) => {
                if (destroyed) return;
                if (error) status.textContent = error;
                else instance = boot(target, options);
            });
            mounted.catch(error => {
                if (!destroyed) status.textContent = error.message;
            });
            const handle = {
                async reset() {
                    await mounted;
                    if (!destroyed) return instance?.reset();
                },
                destroy() {
                    destroyed = true;
                    if (mounts.get(target) === handle) mounts.delete(target);
                    status.remove();
                    instance?.destroy();
                },
            };
            mounts.set(target, handle);
            return handle;
        },
    };
})(DINO_WIDGET_GENERATION, document.currentScript.src);
