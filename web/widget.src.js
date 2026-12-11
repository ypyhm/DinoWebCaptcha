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
        challenge_unavailable: '题目已过期，请换题',
        generation_expired: '验证资源已换代，请刷新页面',
        rate_limited: '请求过于频繁，请稍后再试',
        behavior_retry: '请更换一道验证题',
    };
    const instructions = { slider: '拖动滑条对齐缺口', 'slider-v2': '沿弧线拖动滑块对齐缺口', curve: '分别调整两条滑杆，使虚线与深色实线重合', text: '按顺序点击', icon: '按顺序点击图标' };
    const widgetCss = `
        [data-dino-oss]{--accent:#17674f;--ink:#354f42;--edge:#c6d9ce;--surface:#fff;--track:#edf4f0;
            position:relative;display:grid;box-sizing:border-box;width:min(340px,100%);padding:0 0 17px;border:1px solid var(--edge);
            border-radius:6px;background:var(--surface);color:var(--ink);box-shadow:0 2px 6px #204a3514;
            font:14px/1.4 "Segoe UI","Microsoft YaHei",sans-serif;user-select:none}
        [data-dino-oss][data-dino-theme="dark"]{--accent:#a8ddd1;--ink:#e0edeb;--edge:#435d61;--surface:#182b32;--track:#2a4045;color-scheme:dark}
        [data-dino-oss][data-dino-theme="glass"]{--surface:#ffffffd9;background:var(--surface);backdrop-filter:blur(12px)}
        [data-dino-oss][data-dino-state="open"]{padding:16px 19px 25px;box-shadow:0 12px 28px #17402c24}
        [data-dino-oss] :focus-visible{outline:2px solid #3c9277;outline-offset:2px}
        [data-dino-oss] p{margin:0;color:var(--ink);text-align:center;font-size:12px;font-weight:600}
        [data-dino-oss] [data-dino-part="content"]{display:grid;gap:8px;min-width:0}
        [data-dino-oss] canvas{display:block;width:100%;height:auto;border-radius:5px;cursor:crosshair}
        [data-dino-oss] img{display:block;max-width:100%;height:34px;max-inline-size:100%;object-fit:contain;margin-inline:auto;border-radius:4px}
        [data-dino-oss] input[type="range"]{width:100%;margin:0;accent-color:var(--accent);cursor:pointer}
        [data-dino-oss] button{appearance:none;min-width:0;min-height:28px;border:1px solid var(--edge);border-radius:4px;
            padding:4px 9px;background:var(--surface);color:var(--accent);font-family:inherit;font-size:12px;font-weight:600;line-height:1.2;cursor:pointer}
        [data-dino-oss] button:hover:not(:disabled){background:var(--track)}
        [data-dino-oss] button:disabled{opacity:.55;cursor:default}
        [data-dino-oss] [data-dino-part="trigger"]{width:100%;height:34px;border:0;font-size:14px;font-weight:600}
        [data-dino-oss] [data-dino-part="trigger"]::before{content:"";display:inline-block;box-sizing:border-box;width:15px;height:15px;margin-right:8px;vertical-align:-2px;border:1px solid currentColor;border-radius:3px}
        [data-dino-oss][data-dino-state="success"] [data-dino-part="trigger"]::before{content:"✓";line-height:13px}
        [data-dino-oss] [data-dino-part="actions"]{display:flex;align-items:center;gap:8px}
        [data-dino-oss] [data-dino-part="submit"]{margin-left:auto;background:var(--accent);color:var(--surface);border-color:transparent}
        [data-dino-oss] [data-dino-part="submit"]:hover:not(:disabled){background:var(--accent);filter:brightness(.9)}
        [data-dino-oss] [data-dino-part="brand"]{position:absolute;right:8px;bottom:4px;color:var(--accent);font-size:10px;font-weight:650;
            letter-spacing:.07em;line-height:1;text-decoration:none}
        [data-dino-oss] [data-dino-part="brand"]:hover{text-decoration:underline}
        @media(max-width:360px){[data-dino-oss][data-dino-state="open"]{padding-inline:10px}}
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
            if (session && envelope.iv && envelope.data) {
                const result = await this.__MN_openResponse__(stage, session, request.iv, envelope);
                if (response.ok) return result;
                throw new Error(messages[result.error] || '验证暂不可用，请重试');
            }
            throw new Error(messages[envelope.error] || '验证暂不可用，请重试');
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

        async __MN_render__(board, container, signal, behavior) {
            const canvas = document.createElement('canvas');
            canvas.width = 300;
            canvas.height = 150;
            canvas.setAttribute('aria-label', '验证码题图');
            const context = canvas.getContext('2d');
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
            container.append(canvas);
            if (hint) container.append(hint);
            behavior.ready();
            const clicks = [];
            if (board.mode === 'text' || board.mode === 'icon') {
                const targetCount = board.target_count;
                context.drawImage(background, 0, 0);
                behavior.bind(canvas, 'click', event => {
                    if (clicks.length === targetCount) return false;
                    const rect = canvas.getBoundingClientRect();
                    const x = Math.min(299, Math.floor((event.clientX - rect.left) * 300 / rect.width));
                    const y = Math.min(149, Math.floor((event.clientY - rect.top) * 150 / rect.height));
                    clicks.push({x, y});
                    context.fillStyle = '#bd1435';
                    context.font = 'bold 16px sans-serif';
                    context.fillText(String(clicks.length), x, y);
                });
                return () => clicks.length === targetCount ? clicks : null;
            }
            const slider = (label, maximum) => {
                const input = document.createElement('input');
                input.type = 'range';
                input.setAttribute('aria-label', label);
                input.min = '0';
                input.max = String(maximum);
                input.step = '.25';
                input.value = '0';
                return input;
            };
            const input = slider(piece ? instructions[board.mode] : '左侧曲线高度', piece ? 300 - board.size : 52);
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
            container.append(input);
            if (second) {
                behavior.bind(second, 'input', draw);
                container.append(second);
            }
            draw();
            return () => second ? [Number(input.value), Number(second.value)] : Number(input.value);
        },

        __MN_mount__(target, {siteKey, purpose = 'verify', binding, base = defaultBase, theme = 'light', onSuccess = () => {}} = {}) {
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
            let controller;
            function showBar(passed = false) {
                panel.setAttribute('data-dino-state', passed ? 'success' : 'closed');
                const button = methods.__MN_button__(passed ? '验证成功' : '点击完成安全验证', start);
                button.setAttribute('data-dino-part', 'trigger');
                if (passed) button.disabled = true;
                content.replaceChildren(button);
            }
            function close() {
                controller?.abort();
                showBar();
            }
            function actions(submit) {
                const row = document.createElement('div');
                row.setAttribute('data-dino-part', 'actions');
                row.append(methods.__MN_button__('换题', start), methods.__MN_button__('关闭', close));
                if (submit) row.append(submit);
                return row;
            }
            async function start() {
                controller?.abort();
                controller = new AbortController();
                const {signal} = controller;
                panel.setAttribute('data-dino-state', 'open');
                content.replaceChildren(status);
                status.textContent = '正在加载题面…';
                function error(message) {
                    if (signal.aborted) return;
                    status.textContent = message;
                    content.replaceChildren(status, actions());
                }
                try {
                    if (!window.isSecureContext || !crypto.subtle) throw new Error('请通过 HTTPS 加载验证');
                    const init = await methods.__MN_init__(url, {site_key: siteKey, purpose,
                        flow: binding?.flow, flow_exp: binding?.flow_exp, flow_proof: binding?.flow_proof}, signal);
                    const key = from64(init.key);
                    const session = {id: init.id, key};
                    status.textContent = '正在检查验证请求…';
                    const nonce = await solveHashwx(url, init, signal);
                    const board = await methods.__MN_post__(url, 'puzzle', {mark: init.mark, nonce}, signal, session);
                    if (signal.aborted) return;
                    const behavior = methods.__MN_behavior__(board.behavior_enabled === true);
                    async function submit(answer) {
                        status.textContent = '正在验证…';
                        try {
                            const {token} = await methods.__MN_post__(url, 'verify',
                                {answer, mark: init.mark, behavior: behavior.report()}, signal, session);
                            if (signal.aborted) return;
                            showBar(true);
                            onSuccess(token);
                        } catch (err) { error(err.message); }
                    }
                    const answer = await methods.__MN_render__(board, content, signal, behavior);
                    status.textContent = instructions[board.mode];
                    const send = methods.__MN_button__('提交', () => {
                        const value = answer();
                        if (value === null) return;
                        send.disabled = true;
                        submit(value);
                    });
                    send.setAttribute('data-dino-part', 'submit');
                    content.append(actions(send));
                } catch (err) { error(err.message); }
            }
            showBar();
            target.replaceChildren(panel);
            return {reset: start, destroy() { controller?.abort(); panel.remove(); }};
        },
    }};
    runtime.boot = function (target, options) {
        return runtime.parts.widget.methods.__MN_mount__(target, options);
    };
})();
