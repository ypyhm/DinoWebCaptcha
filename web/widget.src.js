(function () {
    'use strict';

    /* DINO_HASHWX_CORE */
    /* DINO_HASHWX_SOLVER */
    const runtime = window.__DINO_OSS_RUNTIME__;
    const defaultBase = new URL('.', runtime.script);
    const encode = value => new TextEncoder().encode(value);
    const from64 = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
    const messages = {
        incorrect_answer: '答案有误，请换题',
        invalid_handshake: '安全握手失败，请重试',
        invalid_proof: '工作量校验失败，请重试',
        challenge_unavailable: '题目已过期，请换题',
        generation_expired: '验证资源已换代，请刷新页面',
        rate_limited: '请求过于频繁，请稍后再试',
    };
    const instructions = { slider: '拖动滑条对齐缺口', 'slider-v2': '沿弧线拖动滑块对齐缺口', curve: '拖动滑条，使虚线与实线重合', text: '按顺序点击', icon: '按顺序点击图标' };

    runtime.parts.widget = {methods: {
        __MN_to64__(bytes) {
            let result = '';
            for (const byte of new Uint8Array(bytes)) result += String.fromCharCode(byte);
            return btoa(result);
        },
        async __MN_readClient__(probes) {
            const canvas = document.createElement('canvas');
            const context = canvas.getContext('2d');
            let gl = null;
            const checks = {
                canvas: () => Boolean(context),
                pointer: () => 'PointerEvent' in window,
                touch: () => navigator.maxTouchPoints > 0,
                wasm: () => 'WebAssembly' in window,
                webdriver: () => navigator.webdriver === true,
                webgl: () => Boolean(gl = document.createElement('canvas').getContext('webgl')),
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
            let drawing = '';
            let typography = [];
            let graphics = null;
            if (context) {
                try {
                    context.font = '18px sans-serif';
                    context.fillStyle = '#128a90';
                    context.fillText('DinoCaptcha 渲染', 3, 24);
                    drawing = canvas.toDataURL();
                    typography = ['serif', 'sans-serif', 'monospace'].map(family => {
                        context.font = '16px ' + family;
                        return context.measureText('DinoCaptcha 渲染 0123').width;
                    });
                } catch { /* Browsers may disable readback. */ }
            }
            if (gl) {
                try {
                    graphics = [gl.getParameter(gl.VERSION), gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
                        gl.getParameter(gl.MAX_TEXTURE_SIZE), gl.getParameter(gl.MAX_VERTEX_ATTRIBS)];
                    gl.getExtension('WEBGL_lose_context')?.loseContext();
                } catch { /* WebGL information is optional. */ }
            }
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
            const sample = JSON.stringify([drawing, typography, graphics, navigator.platform, navigator.userAgent,
                versions?.platformVersion ?? null, versions?.fullVersionList ?? null,
                navigator.deviceMemory ?? null, screen.width, screen.height, screen.colorDepth, devicePixelRatio,
                navigator.language, navigator.languages, navigator.maxTouchPoints, navigator.hardwareConcurrency,
                Intl.DateTimeFormat().resolvedOptions().timeZone, new Date().getTimezoneOffset(),
                typeof VideoDecoder, typeof WebGL2RenderingContext, typeof WebAssembly.Tag,
                typeof Intl.Segmenter, typeof navigator.pdfViewerEnabled === 'boolean' ? navigator.pdfViewerEnabled : null]);
            const hash = await crypto.subtle.digest('SHA-256', encode(sample));
            const fingerprint = Array.from(new Uint8Array(hash), octet => octet.toString(16).padStart(2, '0')).join('');
            return {environment, fingerprint};
        },

        async __MN_layer__(operation, secret, layer, context, iv, bytes) {
            const [profile, hash, length, parity, config] = DINO_MESSAGE_LAYERS[layer];
            context += '|' + layer + '|' + profile + '|' + config;
            const aad = encode(context);
            const configHash = ['SHA-256', 'SHA-384', 'SHA-512'][config % 3];
            const derive = async (key, digest, data) => {
                const hmac = await crypto.subtle.importKey('raw', key, {name: 'HMAC', hash: digest}, false, ['sign']);
                return crypto.subtle.sign('HMAC', hmac, data);
            };
            const root = await derive(secret, configHash, encode('suite|' + profile + '|' + context));
            const material = await derive(config < 3 ? root : await derive(root, configHash, encode('expand|' + context)), hash, aad);
            const key = await crypto.subtle.importKey('raw', material.slice(0, length), 'AES-GCM', false, [operation]);
            const alg = {name: 'AES-GCM', iv, additionalData: aad};
            if (operation === 'encrypt') {
                const sealed = new Uint8Array(await crypto.subtle.encrypt(alg, key, bytes));
                return parity ? this.__MN_parity__(sealed, false) : sealed;
            }
            return new Uint8Array(await crypto.subtle.decrypt(alg, key, parity ? this.__MN_parity__(bytes, true) : bytes));
        },

        __MN_parity__(bytes, inverse) {
            const out = new Uint8Array(bytes.length);
            const half = Math.ceil(bytes.length / 2);
            for (let i = 0; i < bytes.length; i++) {
                const j = (i >> 1) + (i % 2) * half;
                out[inverse ? i : j] = bytes[inverse ? j : i];
            }
            return out;
        },

        async __MN_sealRequest__(stage, body, session) {
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const innerIv = crypto.getRandomValues(new Uint8Array(12));
            const aad = `dino-v6|${stage}|request|${session.id}|`;
            const inner = await this.__MN_layer__('encrypt', session.key, 0, aad, innerIv, encode(JSON.stringify(body)));
            const packed = new Uint8Array(12 + inner.length);
            packed.set(innerIv);
            packed.set(inner, 12);
            const data = await this.__MN_layer__('encrypt', session.key, 1, aad, iv, packed);
            return {v: 6, id: session.id, iv: this.__MN_to64__(iv), data: this.__MN_to64__(data)};
        },

        async __MN_openResponse__(stage, session, requestIv, envelope) {
            const aad = `dino-v6|${stage}|response|${session.id}|${requestIv}`;
            const packed = await this.__MN_layer__('decrypt', session.key, 1, aad, from64(envelope.iv), from64(envelope.data));
            const plaintext = await this.__MN_layer__('decrypt', session.key, 0, aad, packed.subarray(0, 12), packed.subarray(12));
            return JSON.parse(new TextDecoder().decode(plaintext));
        },

        async __MN_handshake__(base, session, client, website, signal) {
            const key = await crypto.subtle.importKey('raw', session.key, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
            const digest = await crypto.subtle.sign('HMAC', key, encode('dino-honey|' + session.id));
            const proof = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
            const items = {...client.environment, fingerprint: client.fingerprint};
            const entries = await Promise.all(Object.entries(items).map(async ([name, value]) => {
                const iv = crypto.getRandomValues(new Uint8Array(12));
                const aad = 'dino-v6|environment|' + session.id + '|' + name;
                const bytes = await this.__MN_layer__('encrypt', session.key, 0, aad, iv, encode(JSON.stringify(value)));
                const packet = new Uint8Array(12 + bytes.length);
                packet.set(iv);
                packet.set(bytes, 12);
                return [name, this.__MN_to64__(packet)];
            }));
            return this.__MN_post__(base, 'puzzle', {items: Object.fromEntries(entries), phase: 'honey', proof, website}, signal, session);
        },

        async __MN_init__(base, mode, signal) {
            const algorithm = {name: 'ECDH', namedCurve: 'P-256'};
            const peer = await crypto.subtle.importKey('spki', from64(DINO_TRANSPORT_PUBLIC_KEY), algorithm, false, []);
            const local = await crypto.subtle.generateKey(algorithm, false, ['deriveBits']);
            const key = await crypto.subtle.deriveBits({...algorithm, public: peer}, local.privateKey, 256);
            const client = this.__MN_to64__(await crypto.subtle.exportKey('spki', local.publicKey));
            return this.__MN_post__(base, 'init', {mode}, signal, {id: runtime.generation, key, client});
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

        async __MN_render__(board, container, signal) {
            const canvas = document.createElement('canvas');
            canvas.width = 300;
            canvas.height = 150;
            canvas.style.cssText = 'display:block;max-width:100%;height:auto;cursor:crosshair';
            canvas.setAttribute('aria-label', '验证码题图');
            const context = canvas.getContext('2d');
            const background = new Image();
            background.src = 'data:image/png;base64,' + board.image;
            const piece = board.piece ? new Image() : null;
            if (piece) piece.src = 'data:image/png;base64,' + board.piece;
            await Promise.all(piece ? [background.decode(), piece.decode()] : [background.decode()]);
            signal.throwIfAborted();
            const finishedPiece = piece ? this.__MN_finishPuzzlePiece__(piece) : null;
            context.imageSmoothingQuality = 'high';
            container.append(canvas);
            const clicks = [];
            if (board.mode === 'text' || board.mode === 'icon') {
                const targetCount = board.prompt.length;
                context.drawImage(background, 0, 0);
                canvas.addEventListener('click', event => {
                    if (clicks.length === targetCount) return;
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
            const input = document.createElement('input');
            input.type = 'range';
            input.setAttribute('aria-label', instructions[board.mode]);
            input.min = piece ? '0' : '-60';
            input.max = piece ? String(300 - board.size) : '60';
            input.value = '0';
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
                    context.rotate(Math.atan(-bend * 4 * (1 - 2 * t) / span));
                    context.drawImage(finishedPiece, -half, -half, board.size, board.size);
                    context.restore();
                } else {
                    context.beginPath();
                    context.setLineDash([6, 4]);
                    context.strokeStyle = '#fff';
                    context.lineWidth = 2;
                    context.moveTo(20, 75);
                    context.quadraticCurveTo(150, 75 + 2 * value, 280, 75);
                    context.stroke();
                }
            }
            input.addEventListener('input', draw);
            container.append(input);
            draw();
            return () => Number(input.value);
        },

        __MN_mount__(target, {mode = 'slider', base = defaultBase, onSuccess = () => {}} = {}) {
            const methods = this;
            const url = new URL(base, document.baseURI);
            if (!url.pathname.endsWith('/')) url.pathname += '/';
            if (url.origin !== location.origin) throw new Error('Captcha must be served through the page origin');
            const panel = document.createElement('section');
            panel.style.cssText = 'display:grid;gap:.6rem;justify-items:start';
            const status = document.createElement('p');
            status.style.margin = '0';
            status.setAttribute('role', 'status');
            let controller;
            async function start() {
                controller?.abort();
                controller = new AbortController();
                const {signal} = controller;
                const trap = document.createElement('input');
                trap.type = 'text';
                trap.name = 'website';
                trap.autocomplete = 'off';
                trap.tabIndex = -1;
                trap.setAttribute('aria-hidden', 'true');
                trap.style.cssText = 'position:absolute;left:-10000px;width:1px;height:1px;pointer-events:none';
                panel.replaceChildren(status, trap);
                status.textContent = '正在加载题面…';
                function error(message) {
                    if (signal.aborted) return;
                    status.textContent = message;
                    panel.replaceChildren(status, methods.__MN_button__('换题', start));
                }
                try {
                    if (!window.isSecureContext || !crypto.subtle) throw new Error('请通过 HTTPS 加载验证');
                    const init = await methods.__MN_init__(url, mode, signal);
                    const key = from64(init.key);
                    const session = {id: init.id, key};
                    const client = await methods.__MN_readClient__(init.probes);
                    const gate = await methods.__MN_handshake__(url, session, client, trap.value, signal);
                    trap.remove();
                    status.textContent = '正在检查验证请求…';
                    const nonce = await solveHashwx(url, gate, signal);
                    const board = await methods.__MN_post__(url, 'puzzle', {mark: gate.mark, nonce}, signal, session);
                    if (signal.aborted) return;
                    async function submit(answer) {
                        status.textContent = '正在验证…';
                        try {
                            const {token} = await methods.__MN_post__(url, 'verify', {answer, mark: gate.mark}, signal, session);
                            if (signal.aborted) return;
                            status.textContent = '验证成功';
                            panel.replaceChildren(status);
                            onSuccess(token);
                        } catch (err) { error(err.message); }
                    }
                    if (board.mode === 'click') {
                        await submit(true);
                        return;
                    }
                    const answer = await methods.__MN_render__(board, panel, signal);
                    status.textContent = instructions[mode] + (board.prompt ? '「' + board.prompt.join('、') + '」' : '');
                    const send = methods.__MN_button__('提交', () => {
                        const value = answer();
                        if (value === null) return;
                        send.disabled = true;
                        submit(value);
                    });
                    panel.append(send, methods.__MN_button__('换题', start));
                } catch (err) { error(err.message); }
            }
            panel.append(methods.__MN_button__('开始验证', start));
            target.replaceChildren(panel);
            return {reset: start, destroy() { controller?.abort(); panel.remove(); }};
        },
    }};
    runtime.boot = function (target, options) {
        return runtime.parts.widget.methods.__MN_mount__(target, options);
    };
})();
