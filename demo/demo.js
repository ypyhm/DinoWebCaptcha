'use strict';

const mode = document.querySelector('#mode-sel');
const theme = document.querySelector('#theme-sel');
const open = document.querySelector('#open-sel');
const login = document.querySelector('#login-btn');
const again = document.querySelector('#again-btn');
const message = document.querySelector('#login-msg');
const dialog = document.querySelector('#captcha-dialog');
const inlineTarget = document.querySelector('#captcha-box');
const popupTarget = document.querySelector('#captcha-popup');
const controls = {mode, open, theme};
let inlineWidget;
let popupWidget;
let passed = false;

function showStatus(result, redoing = false) {
    passed = result;
    login.disabled = !window.DinoCaptcha || (open.value === 'inline' && !passed);
    document.querySelector('#st-container').textContent = open.value === 'popup' ? 'popup' : 'captcha-box';
    const badge = document.querySelector('#st-ispass');
    badge.textContent = String(passed);
    badge.classList.toggle('pass', passed);
    document.querySelector('#st-again').textContent = String(redoing);
}

function mount(target, onSuccess, onClose) {
    if (!window.DinoCaptcha) {
        message.textContent = '验证暂未加载，请刷新页面。';
        return;
    }
    return window.DinoCaptcha.mount(target, {
        siteKey: 'dino-demo-' + mode.value,
        purpose: 'verify',
        mode: mode.value,
        theme: theme.value,
        onSuccess,
        onClose,
    });
}

function openPopup() {
    message.textContent = '';
    showStatus(false);
    if (!dialog.open) dialog.showModal();
    popupWidget = mount(popupTarget, () => {
        showStatus(true);
        message.textContent = '验证通过，模拟登录成功。';
        dialog.close();
    }, () => dialog.close());
    if (popupWidget) popupWidget.reset();
    else dialog.close();
}

function mountDemo() {
    if (dialog.open) dialog.close();
    inlineWidget?.destroy();
    inlineWidget = undefined;
    message.textContent = '';
    inlineTarget.hidden = open.value === 'popup';
    showStatus(false);
    if (open.value === 'inline') inlineWidget = mount(inlineTarget, () => showStatus(true));
}

dialog.addEventListener('close', () => {
    if (!dialog.open) {
        popupWidget?.destroy();
        popupWidget = undefined;
    }
});
dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close();
});
login.addEventListener('click', () => {
    if (open.value === 'popup') openPopup();
    else if (passed) message.textContent = '验证通过，模拟登录成功。';
});
again.addEventListener('click', () => {
    if (open.value === 'popup') openPopup();
    else {
        message.textContent = '';
        showStatus(false, true);
        inlineWidget?.reset();
    }
});
document.querySelector('#copy-code').addEventListener('click', async event => {
    const button = event.currentTarget;
    const example = document.querySelector('#example-code');
    try {
        await navigator.clipboard.writeText(example.textContent);
        button.textContent = '已复制';
    } catch {
        const selection = getSelection();
        const range = document.createRange();
        range.selectNodeContents(example);
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = '已选中，请手动复制';
    }
    setTimeout(() => { button.textContent = '复制代码'; }, 2200);
});

const url = new URL(location.href);
for (const [name, field] of Object.entries(controls)) {
    const requested = url.searchParams.get(name);
    if (Array.from(field.options).some(option => option.value === requested)) field.value = requested;
    field.addEventListener('change', () => {
        const next = new URL(location.href);
        next.searchParams.set(name, field.value);
        history.replaceState(null, '', next);
        mountDemo();
    });
}
mountDemo();
