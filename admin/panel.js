/*! DinoWebCaptcha | Copyright (c) 2026 DinoCaptcha contributors | Noncommercial license | See LICENSE */
'use strict';
const find = id => document.getElementById(id);
const status = find('status');
let secret = '';
let sites = [];
let previewUrls = [];
const date = value => new Date(value * 1000).toLocaleString();
const rotationFields = new Set(['rotation_minutes', 'lead_minutes', 'success_limit', 'grace_minutes']);
const fields = {
    rotation_minutes: '换代周期（分钟）', lead_minutes: '提前下发（分钟）',
    success_limit: '每代成功验证上限', grace_minutes: '旧代最短过渡（分钟）',
    ip_limit: '通用 IP 限流（每分钟）', outside_limit: '中国大陆外限流（每分钟）',
    fingerprint_limit: '指纹出题限流（每分钟）', retired_weight: '旧代附加限流权重',
    scatter: '背景打散强度（0–6）', ipnet_per_minute: 'IPNet 请求上限（每分钟）',
};
for (const [key, name] of Object.entries(fields)) {
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'number';
    input.id = key;
    input.required = true;
    label.append(name, input);
    find(rotationFields.has(key) ? 'rotation-fields' : 'risk-fields').append(label);
}
const authorizedFetch = (path, method = 'GET', body) =>
    fetch(path, {method, headers: {Authorization: 'Bearer ' + secret}, body});
async function request(path, method, body) {
    const response = await authorizedFetch(path, method, body);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    return data;
}
function showGeneration({generation, building, pending, nextAt, limit}) {
    const detail = generation ? `当前代 ${generation.id} · 成功 ${generation.successes}/${limit} 次 · 创建于 ${date(generation.created)}` : '尚未生成';
    const next = building ? '正在构建' : pending || (generation && generation.successes >= limit) ? '等待换代' :
        nextAt ? `计划换代 ${date(nextAt)}` : '启动换代进程或点击立即换代';
    find('generation').textContent = `${detail} · ${next}`;
    find('rotate').disabled = building;
}

function clearPreviews() {
    for (const url of previewUrls) URL.revokeObjectURL(url);
    previewUrls = [];
    find('backgrounds').replaceChildren();
}

async function load() {
    const currentSecret = secret;
    const [snapshot, siteCatalog] = await Promise.all([request('/settings'), request('/sites')]);
    if (secret !== currentSecret) return;
    renderSites(siteCatalog.sites);
    const {settings, backgrounds, behavior, learning, trajectoryLearning} = snapshot;
    find('behavior-mode').value = settings.behavior_mode;
    find('demo-enabled').checked = settings.demo_enabled === 1;
    find('behavior-totals').textContent = `近 7 天 · 已评估 ${behavior.assessed} · 风险信号 ${behavior.elevated} · 要求换题 ${behavior.retried}`;
    find('behavior-learning').textContent = `时间基线 · 生效 ${learning.ready}/${learning.cohorts} 组 · ${learning.samples} 个样本；轨迹基线 · 生效 ${trajectoryLearning.ready}/${trajectoryLearning.cohorts} 组 · ${trajectoryLearning.samples} 个样本`;
    for (const key of Object.keys(fields)) find(key).value = settings[key];
    find('obfuscation').value = settings.obfuscation;
    find('chunk_count').value = settings.chunk_count;
    for (const key of ['self_defending', 'string_calls']) find(key).checked = settings[key] === 1;
    find('ipnet_enabled').checked = settings.ipnet_enabled === 1;
    find('sha256_compat').checked = settings.sha256_compat === 1;
    showGeneration(snapshot);
    clearPreviews();
    const list = find('backgrounds');
    find('background-count').textContent = `已存 ${backgrounds.length}/64 张`;
    for (const image of backgrounds) {
        const item = document.createElement('li');
        const label = document.createElement('p');
        label.textContent = `背景 #${image.id} · ${date(image.created)}`;
        const thumbnail = document.createElement('img');
        thumbnail.alt = `背景 ${image.id} 预览`;
        thumbnail.width = 300;
        thumbnail.height = 150;
        const preview = document.createElement('button');
        preview.type = 'button';
        preview.textContent = '预览';
        preview.onclick = () => run(async () => {
            const response = await authorizedFetch('/background/' + image.id);
            if (!response.ok) throw new Error('无法读取题图预览');
            if (!item.isConnected) return;
            const blob = await response.blob();
            if (!item.isConnected) return;
            const url = URL.createObjectURL(blob);
            previewUrls.push(url);
            thumbnail.src = url;
            preview.replaceWith(thumbnail);
        });
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.textContent = '删除';
        remove.onclick = () => run(async () => {
            if (!window.confirm('删除这张已上传的题图背景？')) return;
            await request('/background/' + image.id, 'DELETE');
            await load();
        });
        item.append(label, preview, remove);
        list.append(item);
    }
    find('panel').hidden = false;
    find('login').hidden = true;
    find('logout').hidden = false;
}
async function run(action) {
    status.textContent = '处理中…';
    try {
        await action();
        status.textContent = '完成';
    } catch (error) {
        status.textContent = error.message;
    }
}
function submit(form, action) {
    find(form).onsubmit = event => {
        event.preventDefault();
        const button = event.currentTarget.querySelector('button');
        button.disabled = true;
        run(action).finally(() => { button.disabled = false; });
    };
}

const siteForm = find('site-form');
const siteSelect = find('site-select');
function showAppSecret(value = '', siteKey = '') {
    find('app-secret').value = value;
    find('app-secret-label').textContent = value ? `${siteKey} 的新密钥（仅显示一次）` : '';
    find('app-secret-row').hidden = !value;
}
function renderSites(catalog, selected = siteSelect.value) {
    sites = catalog;
    siteSelect.replaceChildren(new Option('新建应用', ''), ...sites.map(site => new Option(site.site_key, site.site_key)));
    siteSelect.value = sites.some(site => site.site_key === selected) ? selected : '';
    const site = sites.find(entry => entry.site_key === siteSelect.value);
    for (const name of ['site_key', 'origin', 'audience']) siteForm.elements[name].value = site?.[name] ?? '';
    siteForm.elements.site_key.readOnly = !!site;
    siteForm.elements.purposes.value = site ? JSON.parse(site.purposes).join(', ') : 'verify';
    const modes = site ? JSON.parse(site.allowed_modes) : null;
    for (const input of siteForm.querySelectorAll('[name="allowed_modes"]')) input.checked = !modes || modes.includes(input.value);
    const rotate = find('app-rotate');
    rotate.hidden = !site;
    rotate.textContent = site?.has_secret ? '更换应用密钥' : '生成应用密钥';
}
siteSelect.onchange = () => {
    showAppSecret();
    renderSites(sites);
};
submit('site-form', async () => {
    const currentSecret = secret;
    const data = new FormData(siteForm);
    const siteKey = data.get('site_key').trim();
    const {app_secret} = await request('/sites', 'POST', JSON.stringify({site_key: siteKey,
        origin: new URL(data.get('origin')).origin, audience: data.get('audience').trim(),
        purposes: data.get('purposes').split(',').map(value => value.trim()).filter(Boolean),
        allowed_modes: data.getAll('allowed_modes')}));
    if (secret !== currentSecret) return;
    showAppSecret(app_secret, siteKey);
    const catalog = await request('/sites');
    if (secret !== currentSecret) return;
    renderSites(catalog.sites, siteKey);
});
find('app-rotate').onclick = () => {
    const site = sites.find(entry => entry.site_key === siteSelect.value);
    if (!site || (site.has_secret && !window.confirm('更换密钥后，旧密钥立即失效。继续？'))) return;
    const button = find('app-rotate');
    const currentSecret = secret;
    button.disabled = true;
    run(async () => {
        const {app_secret} = await request('/sites/credential', 'POST', JSON.stringify({site_key: site.site_key}));
        if (secret !== currentSecret) return;
        showAppSecret(app_secret, site.site_key);
        const {sites: catalog} = await request('/sites');
        if (secret !== currentSecret) return;
        renderSites(catalog, site.site_key);
    }).finally(() => { button.disabled = false; });
};
submit('login', async () => {
    secret = find('secret').value;
    find('secret').value = '';
    try { await load(); } catch (error) { secret = ''; throw error; }
});
find('logout').onclick = () => {
    secret = '';
    showAppSecret();
    renderSites([]);
    clearPreviews();
    find('panel').hidden = true;
    find('logout').hidden = true;
    find('login').hidden = false;
    status.textContent = '';
    find('secret').focus();
};
async function refreshGeneration() {
    if (!secret || find('panel').hidden) return;
    const currentSecret = secret;
    const generation = await request('/generation');
    if (secret === currentSecret && !find('panel').hidden) showGeneration(generation);
}
find('refresh').onclick = () => run(refreshGeneration);
setInterval(() => refreshGeneration().catch(() => {}), 5000);
submit('settings', async () => {
    const fieldsInput = Object.fromEntries(Object.keys(fields).map(key => [key, Number(find(key).value)]));
    await request('/settings', 'POST', JSON.stringify({...fieldsInput, obfuscation: find('obfuscation').value,
        chunk_count: Number(find('chunk_count').value),
        self_defending: Number(find('self_defending').checked),
        string_calls: Number(find('string_calls').checked),
        sha256_compat: Number(find('sha256_compat').checked),
        behavior_mode: Number(find('behavior-mode').value),
        demo_enabled: Number(find('demo-enabled').checked),
        ipnet_enabled: Number(find('ipnet_enabled').checked), ipnet_noncommercial: find('noncommercial').checked}));
    await load();
});
find('export-model').onclick = () => run(async () => {
    const response = await authorizedFetch('/model/export');
    if (!response.ok) throw new Error((await response.json()).error);
    const file = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = file;
    link.download = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '')?.[1] || 'dino-behavior.modal';
    link.click();
    setTimeout(() => URL.revokeObjectURL(file), 1000);
});
find('rotate').onclick = () => run(async () => {
    await request('/rotate', 'POST');
    await refreshGeneration();
});
submit('upload', async () => {
    const file = find('upload').querySelector('input');
    await request('/background', 'POST', file.files[0]);
    file.value = '';
    await load();
});
submit('generate', async () => {
    const [key, prompt] = find('generate').querySelectorAll('input');
    const payload = {key: key.value, prompt: prompt.value};
    key.value = '';
    await request('/generate', 'POST', JSON.stringify(payload));
    await load();
});
