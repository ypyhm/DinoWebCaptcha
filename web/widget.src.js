(function () {
    'use strict';

    /* DINO_HASHWX_CORE */
    /* DINO_HASHWX_SOLVER */
    const runtime = window.__DINO_OSS_RUNTIME__;
    const defaultBase = new URL('.', runtime.script);
    const encode = value => new TextEncoder().encode(value);
    const from64 = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
    const messageCodec = /* generation message codec */ null;

    function checkMessageFunction(fn, expected) {
        return async (...args) => {
            const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', encode(Function.prototype.toString.call(fn))));
            const actual = Array.from(hash, value => value.toString(16).padStart(2, '0')).join('');
            if (actual !== expected) throw new Error('验证资源完整性校验失败，请刷新页面');
            return fn(...args);
        };
    }

    async function deriveMessageKey(secret, hash, data) {
        const hmac = await crypto.subtle.importKey('raw', secret, {name: 'HMAC', hash}, false, ['sign']);
        return crypto.subtle.sign('HMAC', hmac, data);
    }

    async function cryptMessageLayer(operation, bytes, iv, additionalData, derive, length) {
        if (typeof derive !== 'function') throw new Error('验证资源版本不匹配，请刷新页面');
        const material = await derive();
        const key = await crypto.subtle.importKey('raw', material.slice(0, length), 'AES-GCM', false, [operation]);
        return new Uint8Array(await crypto.subtle[operation]({name: 'AES-GCM', iv, additionalData}, key, bytes));
    }

    function packMessageLayer(iv, bytes) {
        const packed = new Uint8Array(iv.length + bytes.length);
        packed.set(iv);
        packed.set(bytes, iv.length);
        return packed;
    }

    function messageParity(bytes, inverse) {
        const out = new Uint8Array(bytes.length);
        const half = Math.ceil(bytes.length / 2);
        for (let i = 0; i < bytes.length; i++) {
            const j = (i >> 1) + (i % 2) * half;
            out[inverse ? i : j] = bytes[inverse ? j : i];
        }
        return out;
    }

    const messages = {
        incorrect_answer: '答案有误，请换题',
        invalid_session_proof: '验证会话已失效，请换题',
        invalid_site_context: '站点验证配置无效',
        invalid_business_binding: '业务验证已失效，请重新开始',
        site_not_allowed: '当前站点或验证用途未启用',
        mode_not_allowed: '当前验证方式未启用',
        invalid_proof: '工作量校验失败，请重试',
        browser_update_required: '请更新浏览器',
        browser_environment_rejected: '当前浏览器环境异常，无法验证',
        challenge_unavailable: '题目已过期，请换题',
        generation_expired: '验证资源已换代，请刷新页面',
        rate_limited: '请求过于频繁，请稍后再试',
        behavior_retry: '请更换一道验证题',
    };
    const instructions = { slider: '拖动滑条对齐缺口', 'slider-v2': '沿弧线拖动滑块对齐缺口', curve: '分别调整两条滑杆，使虚线与深色实线重合', text: '按顺序点击', icon: '按顺序点击图标' };
    const retryableErrors = new Set(['incorrect_answer', 'invalid_session_proof', 'invalid_proof',
        'challenge_unavailable', 'behavior_retry']);
    const widgetCss = `
        [data-dino-oss]{--accent:#17674f;--ink:#4c6257;--edge:#c6d9ce;--surface:#fff;--bar:#f4f9f6;
            --tint:#f1f6f3;--track:#fff;--track-edge:#c8def2;--thumb:#fff;
            position:relative;box-sizing:border-box;width:min(340px,100%);min-height:46px;border:1px solid var(--edge);
            border-radius:6px;background:var(--surface);color:var(--ink);box-shadow:0 2px 6px rgba(32,74,53,.08);
            overflow:hidden;font:14px/1.4 "Segoe UI","Microsoft YaHei",sans-serif;user-select:none}
        [data-dino-oss][data-dino-state="closed"]:hover{border-color:var(--accent)}
        [data-dino-oss][data-dino-state="success"]{--edge:#218263;--bar:transparent;--accent:#218263}
        [data-dino-oss][data-dino-theme="dark"]{--accent:#9cc3f5;--ink:#cfebe3;--edge:#33507e;--surface:#1b2940;
            --bar:#182326;--tint:#243239;--track:#223350;--track-edge:#46688b;--thumb:#31517f;
            color-scheme:dark;box-shadow:0 2px 8px rgba(0,0,0,.45)}
        [data-dino-oss][data-dino-theme="dark"][data-dino-state="success"]{--edge:#218263;--accent:#218263}
        [data-dino-oss][data-dino-theme="glass"]{--surface:rgba(255,255,255,.38);--bar:transparent;
            --edge:rgba(255,255,255,.75);--thumb:rgba(255,255,255,.55);backdrop-filter:blur(16px) saturate(1.6)}
        @supports not (backdrop-filter:blur(1px)){[data-dino-oss][data-dino-theme="glass"]{--surface:rgba(255,255,255,.95);--thumb:#fff}}
        [data-dino-oss][data-dino-state="open"]{box-shadow:0 12px 28px rgba(23,64,44,.14)}
        [data-dino-oss][data-dino-theme="dark"][data-dino-state="open"]{box-shadow:0 6px 20px rgba(0,0,0,.5)}
        [data-dino-oss][data-dino-state="open"][data-dino-mode="slider"]{--accent:#2460a6}
        [data-dino-oss][data-dino-state="open"][data-dino-mode="curve"]{--accent:#126d72;--tint:#e9f6f4}
        [data-dino-oss][data-dino-state="open"][data-dino-mode="text"]{--accent:#8c4c16;--tint:#fff4e6}
        [data-dino-oss][data-dino-state="open"][data-dino-mode="icon"]{--accent:#9a3c67;--tint:#fbeef5}
        [data-dino-oss][data-dino-theme="dark"][data-dino-state="open"]{--tint:#243239}
        [data-dino-oss] :focus-visible{outline:2px solid #3c9277;outline-offset:-3px}
        [data-dino-oss] p{margin:0;color:var(--ink);font-size:12px;font-weight:600;line-height:16px}
        [data-dino-oss] [data-dino-part="content"]{min-width:0}
        [data-dino-oss][data-dino-state="open"] [data-dino-part="content"]{box-sizing:border-box;min-height:310px;padding:14px 18px 44px}
        [data-dino-oss][data-dino-state="open"] [data-dino-frame="slider"],
        [data-dino-oss][data-dino-state="open"] [data-dino-frame="slider-v2"]{min-height:310px}
        [data-dino-oss][data-dino-state="open"] [data-dino-frame="text"]{min-height:340px}
        [data-dino-oss][data-dino-state="open"] [data-dino-frame="icon"]{min-height:328px}
        [data-dino-oss] [data-dino-part="board"]{display:block;box-sizing:border-box;width:min(300px,100%);height:auto;
            margin:6px auto 0;border:1px solid #ccd7ce;border-radius:4px;background:#eee}
        [data-dino-oss] :is([data-dino-frame="text"],[data-dino-frame="icon"]) canvas{cursor:crosshair}
        [data-dino-oss] [data-slot="hint"]{display:flex;align-items:center;gap:5px;min-height:32px;padding:4px 7px;
            margin:4px 0 6px;border-radius:4px;background:var(--tint)}
        [data-dino-oss] [data-slot="hint"] img{max-width:min(164px,60%);height:28px;object-fit:contain;border-radius:4px}
        [data-dino-oss] [data-slot="drag"]{position:relative;display:grid;place-items:center;box-sizing:border-box;
            width:min(300px,100%);height:40px;margin:8px auto 0;overflow:hidden;border:1px solid var(--track-edge);border-radius:4px;background:var(--track)}
        [data-dino-oss] [data-slot="drag"] span{position:absolute;inset:0;display:grid;place-items:center;pointer-events:none;
            color:var(--ink);font-size:13px}
        [data-dino-oss] input[type="range"]{appearance:none;position:relative;box-sizing:border-box;width:100%;height:100%;
            min-height:0;margin:0;padding:0;border:0;border-radius:0;background:transparent;cursor:pointer;touch-action:none}
        [data-dino-oss] input[type="range"]::-webkit-slider-thumb{appearance:none;width:40px;height:40px;border:0;border-radius:4px;
            background:var(--thumb) center/20px no-repeat var(--arrow);box-shadow:0 2px 4px rgba(0,0,0,.1)}
        [data-dino-oss] input[type="range"]::-moz-range-thumb{width:40px;height:40px;border:0;border-radius:4px;
            background:var(--thumb) center/20px no-repeat var(--arrow);box-shadow:0 2px 4px rgba(0,0,0,.1)}
        [data-dino-oss] [data-slot="drag"]{--arrow:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M4 12h15m-6-6 6 6-6 6' fill='none' stroke='%232460a6' stroke-width='1.6'/%3E%3C/svg%3E")}
        [data-dino-oss] [data-dino-frame="curve"] [data-dino-part="board"]{outline:4px solid var(--tint);outline-offset:0}
        [data-dino-oss] button{appearance:none;box-sizing:border-box;padding:0;border:1px solid #ddd;border-radius:4px;
            background:var(--surface);color:inherit;font:inherit;cursor:pointer}
        [data-dino-oss] button:disabled{cursor:default}
        [data-dino-oss] [data-dino-part="trigger"]{display:flex;align-items:center;justify-content:center;gap:7px;
            width:100%;height:44px;border:0;background:var(--bar);color:var(--accent);font-size:14px;font-weight:600}
        [data-dino-oss][data-dino-choice] [data-dino-part="trigger"]{justify-content:flex-start;padding:0 15px;gap:9px}
        [data-dino-oss][data-dino-choice][data-dino-state="closed"] [data-dino-part="trigger"]::before{content:"";display:block;
            box-sizing:border-box;width:16px;height:16px;border:1.5px solid currentColor;border-radius:2px;margin:0 2px}
        [data-dino-oss] [data-dino-part="trigger"] svg{width:18px;height:18px;flex:none}
        [data-dino-oss] [data-dino-part="loading"]{display:grid;place-content:center;justify-items:center;gap:12px;min-height:244px}
        [data-dino-oss] [data-dino-part="loading"]::before{content:"";width:42px;height:42px;
            border:4px solid #514b82;border-right-color:transparent;border-radius:50%;animation:dino-rotation .8s linear infinite}
        @keyframes dino-rotation{to{transform:rotate(360deg)}}
        [data-dino-oss] [data-dino-part="actions"]{position:absolute;bottom:10px;left:18px;right:18px;
            display:flex;align-items:center;gap:10px}
        [data-dino-oss] [data-dino-part="actions"] button:not([data-dino-part="submit"]){display:grid;place-items:center;width:26px;height:26px;color:#666}
        [data-dino-oss] [data-dino-part="actions"] svg{width:14px;height:14px}
        [data-dino-oss] [data-dino-part="actions"] button:hover:not(:disabled){background:#edf4ef}
        [data-dino-oss][data-dino-theme="dark"] [data-dino-part="actions"] button:not([data-dino-part="submit"]){
            background:#223350;border-color:#33507e;color:#9fb6d6}
        [data-dino-oss] [data-dino-part="submit"]{margin-left:auto;min-height:28px;padding:0 14px;background:#e5ece7;color:#51695c;font-size:12px;font-weight:600;border:0}
        [data-dino-oss] [data-dino-part="submit"]:not(:disabled){background:var(--accent);color:#fff}
        [data-dino-oss] :is([data-dino-frame="slider"],[data-dino-frame="slider-v2"]) [data-dino-part="submit"]:not(:focus-visible){
            position:absolute;width:1px;height:1px;min-height:0;padding:0;overflow:hidden;clip-path:inset(50%)}
        [data-dino-oss] [data-dino-result]{position:absolute;z-index:2;inset:auto 0 0;padding:7px 40px 7px 8px;
            text-align:center;background:#eef5fc;color:#244d76;font-size:13px;line-height:18px}
        [data-dino-oss] [data-dino-result="fail"]{inset:14px 18px auto;padding:7px 8px;border-radius:4px;background:#ffebec;color:#9c2838}
        [data-dino-oss] [data-dino-part="brand"]{position:absolute;z-index:1;right:8px;bottom:4px;color:var(--ink);font-size:10px;
            letter-spacing:.07em;line-height:1;text-decoration:none}
        [data-dino-oss][data-dino-state="open"] [data-dino-part="brand"]{bottom:3px}
        [data-dino-oss] [data-dino-part="brand"]:hover{text-decoration:underline}
        @media(max-width:380px){[data-dino-oss][data-dino-state="open"] [data-dino-part="content"]{padding-inline:10px}}
        @media(prefers-reduced-motion:no-preference){
            [data-dino-oss][data-dino-state="open"] [data-dino-part="content"]{animation:dino-panel-in .24s ease-out both}
        }
        @keyframes dino-panel-in{from{opacity:0;transform:translateY(-6px) scale(.985)}}
        @media(prefers-reduced-motion:reduce){[data-dino-oss] [data-dino-part="loading"]::before{animation:none}}
    `;

    runtime.parts.widget = {methods: {
        __MN_to64__(bytes) {
            let result = '';
            for (const byte of new Uint8Array(bytes)) result += String.fromCharCode(byte);
            return btoa(result);
        },
        async __MN_readClient__(probes) {
            const canvas = document.createElement('canvas');
            const context = canvas.getContext('2d');
            const checks = {
                canvas: () => Boolean(context),
                pointer: () => 'PointerEvent' in window,
                touch: () => navigator.maxTouchPoints > 0,
                wasm: () => 'WebAssembly' in window,
                webdriver: () => navigator.webdriver === true,
                webgl: () => Boolean(document.createElement('canvas').getContext('webgl')),
                audio: () => Boolean(window.OfflineAudioContext || window.webkitOfflineAudioContext),
                storage: () => { try { return Boolean(window.localStorage); } catch { return false; } },
                worker: () => 'Worker' in window,
                offscreen_canvas: () => 'OffscreenCanvas' in window,
                resize_observer: () => 'ResizeObserver' in window,
                intersection_observer: () => 'IntersectionObserver' in window,
                media_queries: () => typeof window.matchMedia === 'function',
                image_decoder: () => typeof HTMLImageElement.prototype.decode === 'function',
                performance_clock: () => typeof performance.now === 'function',
                crypto_subtle: () => Boolean(crypto.subtle),
                css_support: () => CSS.supports('display', 'grid'),
            };
            if (!Array.isArray(probes) || new Set(probes).size !== Object.keys(checks).length || probes.length !== Object.keys(checks).length ||
                !probes.every(name => Object.hasOwn(checks, name))) throw new Error('验证组件已更新，请刷新页面');
            const environment = Object.fromEntries(probes.map(name => {
                try { return [name, checks[name]()]; } catch { return [name, false]; }
            }));
            let versions = null;
            try {
                if (navigator.userAgentData?.getHighEntropyValues) {
                    let timeout;
                    try {
                        versions = await Promise.race([
                            navigator.userAgentData.getHighEntropyValues(['platformVersion', 'fullVersionList']),
                            new Promise(resolve => { timeout = setTimeout(resolve, 600, null); }),
                        ]);
                    } finally { clearTimeout(timeout); }
                }
            } catch { /* Client hints are optional. */ }
            return {...environment,
                fp_platform: navigator.userAgentData?.platform || navigator.platform || null,
                fp_browser: versions?.fullVersionList?.map(item => item.brand + ' ' + item.version).join(', ') ||
                    navigator.userAgent.match(/(?:Edg|Chrome|Firefox|Version)\/[\d.]+/)?.[0] || null,
                fp_system: versions?.platformVersion || navigator.userAgent.match(/(?:Windows NT|Android|Mac OS X|CPU (?:iPhone )?OS) [\d._]+/)?.[0] || null,
                fp_cores: navigator.hardwareConcurrency || null,
                fp_memory: navigator.deviceMemory ?? null,
                fp_resolution: [screen.width, screen.height, screen.colorDepth],
                fp_locale: navigator.language || null
            };
        },

        async __MN_sealRequest__(stage, body, session) {
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const innerIv = crypto.getRandomValues(new Uint8Array(12));
            const aad = `dino-v9|${stage}|request|${session.id}|`;
            const data = await messageCodec.seal(session.key, aad, iv, innerIv, encode(JSON.stringify(body)));
            return {v: 9, id: session.id, iv: this.__MN_to64__(iv), data: this.__MN_to64__(data)};
        },

        async __MN_openResponse__(stage, session, requestIv, envelope) {
            const aad = `dino-v9|${stage}|response|${session.id}|${requestIv}`;
            const plaintext = await messageCodec.open(session.key, aad, from64(envelope.iv), from64(envelope.data));
            return JSON.parse(new TextDecoder().decode(plaintext));
        },

        async __MN_init__(base, options, signal) {
            const algorithm = {name: 'ECDH', namedCurve: 'P-256'};
            const peer = await crypto.subtle.importKey('spki', from64(DINO_TRANSPORT_PUBLIC_KEY), algorithm, false, []);
            const local = await crypto.subtle.generateKey(algorithm, false, ['deriveBits']);
            const key = await crypto.subtle.deriveBits({...algorithm, public: peer}, local.privateKey, 256);
            const client = this.__MN_to64__(await crypto.subtle.exportKey('spki', local.publicKey));
            const items = await this.__MN_readClient__(DINO_ENVIRONMENT_PROBES);
            items.wasm = items.wasm && !runtime.sha256Pow && await canUseHashwx(base, signal);
            const entries = await Promise.all(Object.entries(items).map(async ([name, value]) => {
                const iv = crypto.getRandomValues(new Uint8Array(12));
                const aad = 'dino-v9|environment|' + runtime.generation + '|' + name;
                const bytes = await messageCodec.sealItem(key, aad, iv, encode(JSON.stringify(value)));
                return [name, this.__MN_to64__(packMessageLayer(iv, bytes))];
            }));
            return this.__MN_post__(base, 'init', {...options, items: Object.fromEntries(entries)}, signal, {id: runtime.generation, key, client});
        },

        async __MN_post__(base, stage, body, signal, session) {
            const request = await this.__MN_sealRequest__(stage, body, session);
            if (session.client) { request.generation = session.id; request.client = session.client; }
            const response = await fetch(new URL('api/' + stage, base), {
                method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(request), signal,
            });
            const envelope = await response.json();
            let code = envelope.error;
            if (session && envelope.iv && envelope.data) {
                const result = await this.__MN_openResponse__(stage, session, request.iv, envelope);
                if (response.ok) return result;
                code = result.error;
            }
            throw Object.assign(new Error(messages[code] || '验证暂不可用，请重试'), {code});
        },

        __MN_button__(text, click) {
            const element = document.createElement('button');
            element.type = 'button';
            element.textContent = text;
            element.addEventListener('click', click);
            return element;
        },

        __MN_finishPuzzlePiece__(image) {
            const piece = document.createElement('canvas');
            piece.width = image.naturalWidth * 2;
            piece.height = image.naturalHeight * 2;
            const context = piece.getContext('2d');
            context.imageSmoothingQuality = 'high';
            context.filter = 'blur(0.65px)';
            context.drawImage(image, 0, 0, piece.width, piece.height);
            context.filter = 'none';

            const highlight = context.createLinearGradient(piece.width, 0, 0, piece.height);
            highlight.addColorStop(0, 'rgba(255,255,255,.48)');
            highlight.addColorStop(.28, 'rgba(255,255,255,.24)');
            highlight.addColorStop(.68, 'rgba(255,255,255,0)');
            context.globalCompositeOperation = 'source-atop';
            context.fillStyle = highlight;
            context.fillRect(0, 0, piece.width, piece.height);

            const edge = document.createElement('canvas');
            edge.width = piece.width;
            edge.height = piece.height;
            const rim = edge.getContext('2d');
            rim.imageSmoothingQuality = 'high';
            const drawRim = (offsetX, offsetY, color) => {
                rim.globalCompositeOperation = 'source-over';
                rim.clearRect(0, 0, edge.width, edge.height);
                rim.drawImage(image, 0, 0, edge.width, edge.height);
                rim.globalCompositeOperation = 'destination-out';
                rim.drawImage(image, offsetX, offsetY, edge.width, edge.height);
                rim.globalCompositeOperation = 'source-in';
                rim.fillStyle = color;
                rim.fillRect(0, 0, edge.width, edge.height);
                context.drawImage(edge, 0, 0);
            };
            drawRim(-1.4, 1.4, 'rgba(255,255,255,.38)');
            drawRim(1.4, -1.4, 'rgba(16,24,40,.28)');
            return piece;
        },

        __MN_behavior__(enabled) {
            if (!enabled) return {
                ready() {},
                bind(control, type, accept) { control.addEventListener(type, accept); },
                report() { return undefined; },
            };
            let started = 0, trusted = 0, synthetic = 0, previous = null;
            let minGap = null, maxGap = null, firstMs = null, input = 'unknown';
            let dragMoves = 0, dragTurns = 0;
            let stroke;
            function note(event, channel) {
                if (!event.isTrusted) {
                    synthetic = Math.min(255, synthetic + 1);
                    return;
                }
                if (trusted === 0) input = channel;
                else if (input !== channel) input = 'unknown';
                const now = performance.now();
                if (firstMs === null) firstMs = Math.max(0, Math.round(now - started));
                if (previous !== null) {
                    const gap = Math.round(now - previous);
                    minGap = minGap === null ? gap : Math.min(minGap, gap);
                    maxGap = maxGap === null ? gap : Math.max(maxGap, gap);
                }
                previous = now;
                trusted = Math.min(255, trusted + 1);
            }
            return {
                ready() { started = performance.now(); },
                bind(control, type, accept) {
                    let modality = 'unknown';
                    let dragX = null, direction = 0;
                    let pointer;
                    control.addEventListener('pointerdown', event => {
                        if (event.isTrusted && ['mouse', 'touch', 'pen'].includes(event.pointerType)) modality = event.pointerType;
                        dragX = type === 'input' && event.isTrusted && event.pointerType === 'mouse' ? event.clientX : null;
                        direction = 0;
                        if (dragX !== null) pointer = {id: event.pointerId, x: event.clientX, y: event.clientY,
                            time: performance.now(), width: Math.max(1, control.getBoundingClientRect().width), steps: []};
                    });
                    if (type === 'input') control.addEventListener('pointermove', event => {
                        if (!event.isTrusted || dragX === null || event.pointerType !== 'mouse' || !(event.buttons & 1)) return;
                        if (pointer?.id === event.pointerId) {
                            const time = performance.now();
                            const dt = Math.round(time - pointer.time);
                            if (dt >= 28) {
                                const dx = Math.round((event.clientX - pointer.x) * 1024 / pointer.width);
                                const dy = Math.round((event.clientY - pointer.y) * 1024 / pointer.width);
                                if (dt > 1200 || Math.abs(dx) > 1024 || Math.abs(dy) > 1024 || pointer.steps.length >= 28) {
                                    pointer = undefined;
                                } else {
                                    pointer.steps.push([dt, dx, dy]);
                                    Object.assign(pointer, {time, x: event.clientX, y: event.clientY});
                                }
                            }
                        }
                        const delta = event.clientX - dragX;
                        if (Math.abs(delta) < 2) return;
                        dragX = event.clientX;
                        const next = Math.sign(delta);
                        dragMoves = Math.min(255, dragMoves + 1);
                        if (direction !== 0 && direction !== next) dragTurns = Math.min(255, dragTurns + 1);
                        direction = next;
                    });
                    if (type === 'input') {
                        control.addEventListener('pointerup', event => {
                            if (event.isTrusted && pointer?.id === event.pointerId && pointer.steps.length >= 8 &&
                                (!stroke || pointer.steps.length > stroke.length)) stroke = pointer.steps;
                            pointer = undefined;
                            dragX = null;
                        });
                        control.addEventListener('pointercancel', () => { pointer = undefined; dragX = null; });
                    }
                    control.addEventListener('keydown', event => { if (event.isTrusted) modality = 'keyboard'; });
                    control.addEventListener(type, event => {
                        if (accept(event) === false) return;
                        const channel = type === 'click' && event.detail === 0 ? 'assistive' : modality;
                        note(event, channel);
                    });
                },
                report() {
                    return {v: 1, input, elapsed: Math.min(180000, Math.max(0, Math.round(performance.now() - started))),
                        first_ms: firstMs, trusted, synthetic, min_gap: minGap, max_gap: maxGap,
                        drag_moves: dragMoves, drag_turns: dragTurns, stroke: input === 'mouse' ? stroke : undefined};
                },
            };
        },

        async __MN_render__(board, container, signal, behavior, canSubmit) {
            const canvas = document.createElement('canvas');
            const scale = board.mode === 'icon' ? 2 : 1;
            canvas.width = 300 * scale;
            canvas.height = 150 * scale;
            canvas.setAttribute('aria-label', '验证码题图');
            canvas.setAttribute('data-dino-part', 'board');
            const context = canvas.getContext('2d');
            if (scale === 2) context.scale(scale, scale);
            const background = new Image();
            background.src = 'data:image/png;base64,' + board.image;
            const piece = board.piece ? new Image() : null;
            if (piece) piece.src = 'data:image/png;base64,' + board.piece;
            const hint = board.hint_strip ? new Image() : null;
            if (hint) {
                hint.alt = '需要按顺序点击的' + (board.mode === 'text' ? '字符' : '图标');
                hint.src = 'data:image/png;base64,' + board.hint_strip;
            }
            await Promise.all([background, piece, hint].filter(Boolean).map(image => image.decode()));
            signal.throwIfAborted();
            const finishedPiece = piece ? this.__MN_finishPuzzlePiece__(piece) : null;
            context.imageSmoothingQuality = 'high';
            const hintLine = hint ? document.createElement('div') : null;
            if (hintLine) {
                hintLine.setAttribute('data-slot', 'hint');
                const label = document.createElement('p');
                label.textContent = '请按顺序点击：';
                hintLine.append(label, hint);
                container.append(hintLine);
            }
            container.append(canvas);
            behavior.ready();
            const clicks = [];
            if (board.mode === 'text' || board.mode === 'icon') {
                const targetCount = board.target_count;
                context.drawImage(background, 0, 0, 300, 150);
                behavior.bind(canvas, 'click', event => {
                    const rect = canvas.getBoundingClientRect();
                    const x = Math.max(0, Math.min(299, Math.floor((event.clientX - rect.left) * 300 / rect.width)));
                    const y = Math.max(0, Math.min(149, Math.floor((event.clientY - rect.top) * 150 / rect.height)));
                    const mark = clicks.findIndex(point => Math.hypot(x - point.x, y - point.y) <= 9);
                    if (mark >= 0) clicks.splice(mark, 1);
                    else if (clicks.length === targetCount) return false;
                    else clicks.push({x, y});
                    context.drawImage(background, 0, 0, 300, 150);
                    for (const [index, point] of clicks.entries()) {
                        context.beginPath();
                        context.arc(point.x, point.y, 9, 0, 2 * Math.PI);
                        context.fillStyle = 'rgba(26,115,217,.88)';
                        context.fill();
                        context.fillStyle = '#fff';
                        context.font = '12px sans-serif';
                        context.textAlign = 'center';
                        context.textBaseline = 'middle';
                        context.fillText(String(index + 1), point.x, point.y);
                    }
                    canSubmit(clicks.length === targetCount);
                });
                return () => clicks.length === targetCount ? clicks : null;
            }
            const slider = (label, maximum) => {
                const track = document.createElement('div');
                track.setAttribute('data-slot', 'drag');
                track.setAttribute('data-dino-part', 'track');
                const hint = document.createElement('span');
                hint.textContent = label;
                const input = document.createElement('input');
                input.type = 'range';
                input.setAttribute('aria-label', label);
                input.min = '0';
                input.max = String(maximum);
                input.step = '.25';
                input.value = '0';
                track.append(hint, input);
                container.append(track);
                return input;
            };
            const input = slider(piece ? (board.mode === 'slider-v2' ? '拖动滑块，沿弧线对齐缺口' : '拖动滑块完成验证') : '左侧曲线高度',
                piece ? 300 - board.size : 52);
            const second = piece ? null : slider('右侧曲线深度', 52);
            function draw() {
                context.drawImage(background, 0, 0);
                const value = Number(input.value);
                if (piece) {
                    const half = board.size / 2;
                    const span = canvas.width - board.size;
                    const t = value / span;
                    const bend = board.bend || 0;
                    if (bend) {
                        context.beginPath();
                        context.strokeStyle = 'rgba(255,255,255,.78)';
                        context.setLineDash([4, 4]);
                        context.moveTo(half, board.y + half);
                        context.quadraticCurveTo(canvas.width / 2, board.y + half - bend * 2, canvas.width - half, board.y + half);
                        context.stroke();
                    }
                    context.save();
                    context.translate(value + half, board.y + half - bend * 4 * t * (1 - t));
                    context.rotate(Math.atan(-bend * 4 * (1 - 2 * t) / span) + (board.tilt || 0));
                    context.drawImage(finishedPiece, -half, -half, board.size, board.size);
                    context.restore();
                } else {
                    context.beginPath();
                    context.setLineDash([6, 4]);
                    context.strokeStyle = '#fff';
                    context.lineWidth = 2;
                    const points = [0, value, -Number(second.value), 0];
                    context.moveTo(20, 75);
                    for (let index = 0; index < points.length - 1; index++) {
                        const width = 260 / (points.length - 1);
                        const start = 20 + index * width;
                        const end = start + width;
                        context.bezierCurveTo(start + width / 3, 75 + points[index],
                            end - width / 3, 75 + points[index + 1], end, 75 + points[index + 1]);
                    }
                    context.stroke();
                }
            }
            behavior.bind(input, 'input', draw);
            if (second) behavior.bind(second, 'input', draw);
            draw();
            return () => second ? [Number(input.value), Number(second.value)] : Number(input.value);
        },

        __MN_mount__(target, {siteKey, purpose = 'verify', binding, base = defaultBase, theme = 'light', mode = 'auto',
            onSuccess = () => {}, onClose = () => {}} = {}) {
            const methods = this;
            if (typeof siteKey !== 'string' || !siteKey) throw new Error('请设置已登记的 siteKey');
            const url = new URL(base, document.baseURI);
            if (!url.pathname.endsWith('/')) url.pathname += '/';
            if (url.origin !== location.origin) throw new Error('Captcha must be served through the page origin');
            const panel = document.createElement('section');
            panel.setAttribute('data-dino-oss', '');
            panel.setAttribute('data-dino-theme', ['light', 'dark', 'glass'].includes(theme) ? theme : 'light');
            panel.setAttribute('aria-label', 'Dino 安全验证');
            const style = document.createElement('style');
            style.textContent = widgetCss;
            const content = document.createElement('div');
            content.setAttribute('data-dino-part', 'content');
            const brand = document.createElement('a');
            brand.setAttribute('data-dino-part', 'brand');
            brand.href = 'https://github.com/ypyhm/DinoWebCaptcha';
            brand.target = '_blank';
            brand.rel = 'noopener noreferrer';
            brand.setAttribute('aria-label', 'Dino GitHub 仓库');
            brand.textContent = 'Dino';
            panel.append(style, content, brand);
            const status = document.createElement('p');
            status.setAttribute('role', 'status');
            status.setAttribute('data-dino-part', 'status');
            const shield = '<path d="M12 2.5l7.5 2.8v6.2c0 4.6-3.2 7.9-7.5 10.3C7.7 19.4 4.5 16.1 4.5 11.5V5.3L12 2.5z"/>';
            function icon(path) {
                const node = document.createElement('span');
                node.setAttribute('aria-hidden', 'true');
                node.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + path + '</svg>';
                return node;
            }
            let controller, retryTimer;
            function cancelAttempt() {
                if (retryTimer !== undefined) clearTimeout(retryTimer);
                retryTimer = undefined;
                controller?.abort();
            }
            const open = () => start(false);
            function showBar(passed = false) {
                panel.setAttribute('data-dino-state', passed ? 'success' : 'closed');
                panel.setAttribute('data-dino-mode', mode);
                content.setAttribute('data-dino-frame', '');
                if (mode === 'auto') panel.setAttribute('data-dino-choice', '');
                const button = methods.__MN_button__('', open);
                const label = document.createElement('span');
                label.textContent = passed ? '验证成功' : '点击完成安全验证';
                if (passed || mode !== 'auto') button.append(icon(passed ? shield + '<path d="m8 12 3 3 5-6"/>' : shield));
                button.append(label);
                button.setAttribute('data-dino-part', 'trigger');
                if (passed) button.disabled = true;
                content.replaceChildren(button);
            }
            function close() {
                cancelAttempt();
                showBar();
                onClose();
            }
            function actions(submit) {
                const row = document.createElement('div');
                row.setAttribute('data-dino-part', 'actions');
                const configs = [
                    ['更换验证题目', open, '<path d="M20 11.5a8 8 0 1 0-2.3 6.1M20 5v6h-6"/>'],
                    ['关闭验证', close, '<path d="m6 6 12 12M18 6 6 18"/>'],
                ];
                for (const [label, handler, path] of configs) {
                    const button = methods.__MN_button__('', handler);
                    button.setAttribute('aria-label', label);
                    button.title = label;
                    button.append(icon(path));
                    row.append(button);
                }
                if (submit) row.append(submit);
                return row;
            }
            async function start(automatic) {
                cancelAttempt();
                controller = new AbortController();
                const {signal} = controller;
                panel.setAttribute('data-dino-state', 'open');
                content.setAttribute('data-dino-frame', '');
                content.replaceChildren(status);
                status.setAttribute('data-dino-part', 'loading');
                status.removeAttribute('data-dino-result');
                status.textContent = '正在加载题面…';
                function error(err, showResult = false) {
                    if (signal.aborted) return;
                    const willRetry = !automatic && retryableErrors.has(err.code);
                    status.setAttribute('data-dino-part', 'status');
                    if (showResult) status.setAttribute('data-dino-result', 'fail');
                    status.textContent = willRetry ? err.message + '，即将自动换题' : err.message;
                    content.replaceChildren(status, actions());
                    if (willRetry) retryTimer = setTimeout(() => {
                        if (!signal.aborted) start(true);
                    }, 1500);
                }
                try {
                    if (!window.isSecureContext || !crypto.subtle) throw new Error('请通过 HTTPS 加载验证');
                    const init = await methods.__MN_init__(url, {site_key: siteKey, purpose,
                        flow: binding?.flow, flow_exp: binding?.flow_exp, flow_proof: binding?.flow_proof}, signal);
                    const key = from64(init.key);
                    const session = {id: init.id, key};
                    status.textContent = '正在检查验证请求…';
                    const nonce = await solveHashwx(url, init, signal);
                    const board = await methods.__MN_post__(url, 'puzzle', {mark: init.mark, nonce, pixel_ratio:2}, signal, session);
                    if (signal.aborted) return;
                    panel.setAttribute('data-dino-mode', board.mode);
                    content.setAttribute('data-dino-frame', board.mode);
                    status.setAttribute('data-dino-part', 'status');
                    const behavior = methods.__MN_behavior__(board.behavior_enabled === true);
                    async function submit(answer) {
                        status.setAttribute('data-dino-result', 'loading');
                        status.textContent = '正在验证…';
                        try {
                            const {token} = await methods.__MN_post__(url, 'verify',
                                {answer, mark: init.mark, behavior: behavior.report()}, signal, session);
                            if (signal.aborted) return;
                            showBar(true);
                            onSuccess(token);
                        } catch (err) { error(err, true); }
                    }
                    const send = methods.__MN_button__('提交', () => {
                        const value = answer();
                        if (value === null || send.disabled) return;
                        send.disabled = true;
                        submit(value);
                    });
                    send.setAttribute('data-dino-part', 'submit');
                    send.disabled = board.mode === 'text' || board.mode === 'icon';
                    const answer = await methods.__MN_render__(board, content, signal, behavior, ready => { send.disabled = !ready; });
                    status.textContent = instructions[board.mode];
                    content.append(actions(send));
                    if (board.mode === 'slider' || board.mode === 'slider-v2') {
                        const input = content.querySelector('input[type="range"]');
                        let valueAtPress = null;
                        input.addEventListener('pointerdown', () => { valueAtPress = input.value; });
                        input.addEventListener('pointercancel', () => { valueAtPress = null; });
                        input.addEventListener('pointerup', () => {
                            if (valueAtPress !== null && valueAtPress !== input.value) send.click();
                            valueAtPress = null;
                        });
                        input.addEventListener('keydown', event => {
                            if (event.key === 'Enter') {
                                event.preventDefault();
                                send.click();
                            }
                        });
                    }
                } catch (err) { error(err); }
            }
            showBar();
            target.replaceChildren(panel);
            return {reset: open, destroy() { cancelAttempt(); panel.remove(); }};
        },
    }};
    runtime.boot = function (target, options) {
        return runtime.parts.widget.methods.__MN_mount__(target, options);
    };
})();
