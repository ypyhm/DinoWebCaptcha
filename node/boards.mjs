import { randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync, crc32 } from 'node:zlib';
import { placeTextGlyphs, renderTextGlyphs, textCharacters, textHintCell, textHintInset } from './text-glyphs.mjs';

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

function curveAt(points, u) {
    const index = Math.min(2, Math.floor(u * 3));
    const t = u * 3 - index;
    const smooth = t * t * (3 - 2 * t);
    return 75 + points[index] + (points[index + 1] - points[index]) * smooth;
}

const mix = (color, target, alpha) => color.map((value, i) => Math.round(value + (target[i] - value) * alpha));

export function makeBoard(mode, rgb, scatter = 0) {
    if (!['slider','slider-v2','curve','text','icon'].includes(mode)) throw new Error('Unsupported mode');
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
        const minX = 58;
        const maxX = 250;
        const x = randomInt(minX * 4, maxX * 4 + 1) / 4;
        const bend = mode === 'slider-v2' ? randomInt(32, 58) : 0;
        const y = bend ? randomInt(79, 102) : randomInt(30, 98);
        const size = randomInt(29, 39);
        const tilt = randomInt(-18, 19) * Math.PI / 180;
        const center = size / 2;
        const mainMask = randomInt(sliderMasks.length);
        const otherMask = bend ? (mainMask + randomInt(1, sliderMasks.length)) % sliderMasks.length : mainMask;
        const decoyCandidates = Array.from({length: maxX - minX + 1}, (_, index) => minX + index)
            .filter(candidate => Math.abs(candidate - x) >= Math.max(size + 20, 62));
        const decoyX = decoyCandidates[randomInt(decoyCandidates.length)];
        const mainWarp = randomInt(50, 150) / 100;
        const mainScale = randomInt(85, 101) / 100;
        function gap(left, maskIndex, scale, warp) {
            const t = left / (W - size);
            const top = y - bend * 4 * t * (1 - t);
            const angle = Math.atan(-bend * 4 * (1 - 2 * t) / (W - size)) + tilt;
            const mask = sliderMasks[maskIndex];
            function inside(u, v) {
                const sx = ((u - center) / scale + center + warp * Math.sin(v / 4)) * 48 / size;
                const sy = ((v - center) / scale + center + warp * Math.cos(u / 5)) * 48 / size;
                return mask[Math.floor(sy)]?.[Math.floor(sx)] === '1';
            }
            return {cx: left + center, cy: top + center, cos: Math.cos(angle), sin: Math.sin(angle), inside};
        }
        const correct = gap(x, mainMask, mainScale, mainWarp);
        const distractor = gap(decoyX, otherMask, bend ? randomInt(85, 101) / 100 : mainScale,
            bend ? randomInt(50, 150) / 100 : mainWarp);
        const gaps = [correct, distractor];
        const image = png(W, H, (px, py) => {
            const color = texture(px, py);
            for (const {cx, cy, cos, sin, inside} of gaps) {
                const dx = px + 0.5 - cx;
                const dy = py + 0.5 - cy;
                if (Math.abs(dx) > size || Math.abs(dy) > size) continue;
                const sx = cos * dx + sin * dy + center;
                const sy = -sin * dx + cos * dy + center;
                if (!inside(sx, sy)) continue;
                const rim = !inside(sx + 1, sy) || !inside(sx, sy - 1);
                return mix(color, rim ? [232, 240, 244] : ink, rim ? 0.38 : 0.37 + 0.12 * Math.sin((sx + sy) / 8));
            }
            return color;
        });
        const {cx, cy, cos, sin, inside} = correct;
        const piece = png(size, size, (px, py) => {
            if (!inside(px + 0.5, py + 0.5)) return [0, 0, 0, 0];
            const dx = px + 0.5 - center, dy = py + 0.5 - center;
            return [...original(Math.floor(cx + cos * dx - sin * dy), Math.floor(cy + sin * dx + cos * dy)), 255];
        }, true);
        return [{image, piece, y, size, tilt, ...(bend ? {bend} : {})}, x];
    }
    if (mode === 'curve') {
        const heights = [randomInt(64, 201) / 4, randomInt(64, 201) / 4];
        const curve = [0, heights[0], -heights[1], 0];
        const guides = [curve, [12, -25, 9, -18], [-14, 7, 24, 13]];
        const image = png(W, H, (x, y) => {
            const u = (x - 20) / 260;
            const color = texture(x, y);
            if (u < 0 || u > 1) return color;
            const line = guides.findIndex(points => Math.abs(y - curveAt(points, u)) < 1.8);
            return line < 0 ? color : mix(color, line === 0 ? ink : [225, 235, 245], line === 0 ? .68 : .32);
        });
        return [{image}, heights];
    }
    if (mode === 'text') {
        const count = randomInt(6, Math.min(9, textCharacters.length) + 1);
        const available = textCharacters.slice();
        const letters = Array.from({length: count}, () => available.splice(randomInt(available.length), 1)[0]);
        const order = letters.map((_, index) => index);
        const targets = Array.from({length: randomInt(3, 5)}, () => order.splice(randomInt(order.length), 1)[0]);
        const positions = placeTextGlyphs(count);
        const image = png(W, H, renderTextGlyphs(letters, positions, texture));
        const prompt = targets.map(index => letters[index]);
        const hintWidth = prompt.length * textHintCell + textHintInset * 2;
        const hintCenter = textHintCell / 2;
        const hintPositions = prompt.map((_, index) => ({x: textHintInset + index * textHintCell + hintCenter, y: hintCenter}));
        const hint = renderTextGlyphs(prompt, hintPositions, () => [255, 255, 255],
            {width: hintWidth, height: textHintCell, hint: true});
        return [{image, target_count: prompt.length, hint_strip: png(hintWidth, textHintCell, hint)}, targets.map(index => positions[index])];
    }
    const available = Object.keys(iconNames);
    const letters = Array.from({length: 8}, () => available.splice(randomInt(available.length), 1)[0]);
    const order = Array.from({length: 8}, (_, index) => index);
    const targets = Array.from({length: 3}, () => order.splice(randomInt(order.length), 1)[0]);
    const variants = letters.map(() => {
        const angle = randomInt(-25, 26) * Math.PI / 180;
        return {cos: Math.cos(angle), sin: Math.sin(angle), dx: randomInt(-6, 7), dy: randomInt(-6, 7),
            scale: randomInt(78, 113) / 100, warp: randomInt(1, 4), cover: randomInt(-18, 19)};
    });
    const image = png(W, H, (x, y) => {
        const index = Math.floor(y / 75) * 4 + Math.floor(x / 75);
        const {cos, sin, dx, dy, scale, warp, cover} = variants[index];
        const u = x % 75 - 37.5 - dx, v = y % 75 - 37.5 - dy;
        const sx = (cos * u + sin * v) / scale + warp * Math.sin(v / 8);
        const sy = (-sin * u + cos * v) / scale + warp * Math.cos(u / 7);
        const on = masks[letters[index]][Math.floor(sy + 24)]?.[Math.floor(sx + 24)];
        return on === '1' && Math.abs(sy - cover) > 0.8 ? ink : texture(x, y);
    });
    const hint = png(textHintInset * 2 + targets.length * textHintCell, textHintCell, (x, y) => {
        const index = Math.floor((x - textHintInset) / textHintCell);
        const mask = masks[letters[targets[index]]];
        const left = (x - textHintInset) % textHintCell - 2;
        return mask?.[y - 2]?.[left] === '1' ? ink : [255, 255, 255];
    });
    return [{image, target_count: targets.length, hint_strip: hint}, targets.map(index => ({
        x: Math.floor(index % 4 * 75 + 37.5 + variants[index].dx),
        y: Math.floor(Math.floor(index / 4) * 75 + 37.5 + variants[index].dy),
    }))];
}

export function matches(mode, expected, answer) {
    if (mode === 'slider' || mode === 'slider-v2') return Number.isFinite(answer) && Math.abs(answer - expected) <= 1.25;
    if (mode === 'curve') return Array.isArray(answer) && Array.isArray(expected) && answer.length === 2 && expected.length === 2 &&
        answer.every((value, i) => Number.isFinite(value) && Math.abs(value - expected[i]) <= 2);
    if (!Array.isArray(answer) || answer.length !== expected.length) return false;
    return answer.every((point, i) => {
        const {x, y} = point ?? {};
        if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || x >= W || y < 0 || y >= H) return false;
        const target = expected[i];
        return (x - target.x) ** 2 + (y - target.y) ** 2 <= 25 ** 2;
    });
}
