'use strict';

const mode = document.querySelector('#mode');
const theme = document.querySelector('#theme');
const result = document.querySelector('#result');
let widget;

function mountDemo() {
    result.textContent = '';
    if (!window.DinoCaptcha) {
        result.textContent = '验证暂未加载，请刷新页面。';
        return;
    }
    widget = window.DinoCaptcha.mount('#captcha', {
        siteKey: 'dino-demo-' + mode.value,
        purpose: 'verify',
        theme: theme.value,
        onSuccess() { result.textContent = '验证成功'; },
    });
}

mode.addEventListener('change', () => {
    const url = new URL(location.href);
    url.searchParams.set('mode', mode.value);
    history.replaceState(null, '', url);
    mountDemo();
});
theme.addEventListener('change', mountDemo);
document.querySelector('#again').addEventListener('click', () => {
    result.textContent = '';
    widget?.reset();
});
const requested = new URL(location.href).searchParams.get('mode');
if (Array.from(mode.options).some(option => option.value === requested)) mode.value = requested;
mountDemo();
