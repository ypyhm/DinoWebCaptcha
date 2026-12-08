import { randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync, crc32 } from 'node:zlib';

const glyphs = JSON.parse(readFileSync(new URL('../shared/glyphs.json', import.meta.url)));
const masks = JSON.parse(readFileSync(new URL('../shared/slider-masks.json', import.meta.url)));
const iconNames = JSON.parse(readFileSync(new URL('../shared/icon-names.json', import.meta.url)));
const sliderMasks = Object.values(masks);
const W = 300;
const H = 150;
const ink = [27, 51, 85];

function png(width, height, pixel, alpha = false) {
    const channels = alpha ? 4 : 3;
    const rows = Buffer.alloc((width * channels + 1) * height);
    for (let y = 0; y < height; y++) {
        for (let x = 0; x < width; x++) {
            rows.set(pixel(x, y), y * (width * channels + 1) + 1 + x * channels);
        }
    }
    function chunk(name, data) {
        const body = Buffer.concat([Buffer.from(name), data]);
        const length = Buffer.alloc(4);
        const crc = Buffer.alloc(4);
        length.writeUInt32BE(data.length);
        crc.writeUInt32BE(crc32(body));
        return Buffer.concat([length, body, crc]);
    }
    const header = Buffer.alloc(13);
    header.writeUInt32BE(width);
    header.writeUInt32BE(height, 4);
    header.set([8, alpha ? 6 : 2], 8);
    return Buffer.concat([
        Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', header),
        chunk('IDAT', deflateSync(rows)), chunk('IEND', Buffer.alloc(0)),
    ]).toString('base64');
}

export function makeBoard(mode, rgb, scatter = 0) {
    if (mode === 'click') return [{}, true];
    const a = randomInt(100);
    const b = randomInt(100);
    function original(x, y) {
        if (rgb?.length === W * H * 3) {
            const at = (y * W + x) * 3;
            return [0, 1, 2].map(i => Math.round((rgb[at + i] * 3 + 245) / 4));
        }
        const shade = Math.round(17 * Math.sin((x + a) / 23) + 16 * Math.cos((y + b) / 16));
        return [143 + shade, 185 + shade, 205 + Math.round(shade / 2)];
    }
    function texture(x, y) {
        if (!scatter) return original(x, y);
        const spread = scatter * 2 + 1;
        const sx = Math.max(0, Math.min(W - 1, x + (x * 37 + y * 61 + a) % spread - scatter));
        const sy = Math.max(0, Math.min(H - 1, y + (x * 61 + y * 13 + b) % spread - scatter));
        return original(sx, sy);
    }
    if (mode === 'slider' || mode === 'slider-v2') {
        const x = randomInt(58, 256);
        const bend = mode === 'slider-v2' ? randomInt(32, 58) : 0;
        const y = bend ? randomInt(79, 102) : randomInt(30, 98);
        const size = 32;
        const t = x / (W - size);
        const top = y - bend * 4 * t * (1 - t);
        const angle = Math.atan(-bend * 4 * (1 - 2 * t) / (W - size));
        const [cos, sin] = [Math.cos(angle), Math.sin(angle)];
        const mask = sliderMasks[randomInt(sliderMasks.length)];
        const inside = (u, v) => mask[Math.floor(v * 48 / size)]?.[Math.floor(u * 48 / size)] === '1';
        const image = png(W, H, (px, py) => {
            const dx = px + 0.5 - x - size / 2;
            const dy = py + 0.5 - top - size / 2;
            if (Math.abs(dx) < size && Math.abs(dy) < size &&
                inside(cos * dx + sin * dy + size / 2, -sin * dx + cos * dy + size / 2)) return ink;
            return texture(px, py);
        });
        const piece = png(size, size, (px, py) => {
            if (!inside(px + 0.5, py + 0.5)) return [0, 0, 0, 0];
            const dx = px + 0.5 - size / 2, dy = py + 0.5 - size / 2;
            return [...original(Math.floor(x + size / 2 + cos * dx - sin * dy),
                Math.floor(top + size / 2 + sin * dx + cos * dy)), 255];
        }, true);
        return [{image, piece, y, size, ...(bend ? {bend} : {})}, x];
    }
    if (mode === 'curve') {
        const bend = (randomInt(2) === 0 ? -1 : 1) * randomInt(19, 55);
        const image = png(W, H, (x, y) => {
            const u = (x - 20) / 260;
            return u >= 0 && u <= 1 && Math.abs(y - 75 - bend * 4 * u * (1 - u)) < 2 ? ink : texture(x, y);
        });
        return [{image}, bend];
    }
    const icon = mode === 'icon';
    const available = Object.keys(icon ? iconNames : glyphs);
    const letters = Array.from({length: 8}, () => available.splice(randomInt(available.length), 1)[0]);
    const order = Array.from({length: 8}, (_, index) => index);
    const targets = Array.from({length: 3}, () => order.splice(randomInt(order.length), 1)[0]);
    const image = png(W, H, (x, y) => {
        const col = Math.floor(x / 75);
        const row = Math.floor(y / 75);
        if (icon) return masks[letters[row * 4 + col]][y % 75 - 13]?.[x % 75 - 13] === '1' ? ink : texture(x, y);
        const gx = Math.floor((x % 75 - 20) / 5);
        const gy = Math.floor((y % 75 - 20) / 5);
        return glyphs[letters[row * 4 + col]][gy]?.[gx] === '1' ? ink : texture(x, y);
    });
    return [{image, prompt: targets.map(i => icon ? iconNames[letters[i]] : letters[i])}, targets];
}

export function matches(mode, expected, answer) {
    if (mode === 'click') return answer === true;
    if (mode === 'slider' || mode === 'slider-v2' || mode === 'curve') return Number.isInteger(answer) && Math.abs(answer - expected) <= 5;
    if (!Array.isArray(answer) || answer.length !== expected.length) return false;
    return answer.every((point, i) => {
        const {x, y} = point ?? {};
        return Number.isInteger(x) && Number.isInteger(y) &&
            x >= 0 && x < W && y >= 0 && y < H &&
            Math.floor(y / 75) * 4 + Math.floor(x / 75) === expected[i];
    });
}
