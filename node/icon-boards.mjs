import {randomInt} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {PNG} from 'pngjs';

const atlas = PNG.sync.read(readFileSync(new URL('../shared/icon-glyphs.png', import.meta.url)));
const tile = 64;
const columns = atlas.width / tile;
const palette = [[26,58,90],[119,43,63],[24,96,74],[88,59,128],[134,70,35],[31,92,109],[47,59,69]];
const shuffle = values => {
    for (let i = values.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [values[i], values[j]] = [values[j], values[i]];
    }
    return values;
};
const sampleRow = (offset, count, length = columns) =>
    shuffle(Array.from({length}, (_, index) => offset + index)).slice(0, count);

function positions(count) {
    const points = [];
    for (let attempt = 0; attempt < 240 && points.length < count; attempt++) {
        const x = randomInt(24, 277), y = randomInt(24, 127);
        if (points.every(p => (x - p.x) ** 2 + (y - p.y) ** 2 >= 45 ** 2)) points.push({x, y});
    }
    if (points.length === count) return points;
    return shuffle(Array.from({length:10}, (_, index) => ({
        x:30 + (index % 5) * 60 + randomInt(-4,5), y:39 + Math.floor(index / 5) * 72 + randomInt(-6,7),
    }))).slice(0, count);
}

function render(width, height, scale, glyphs, tint, background, png) {
    const area = width * height;
    const coverage = new Float32Array(area);
    const colors = new Uint8Array(area);
    for (const {glyph, x, y, size, angle, color, warp = 0, phase = 0} of glyphs) {
        const cx = x * scale, cy = y * scale;
        const left = glyph % columns * tile, top = Math.floor(glyph / columns) * tile;
        const a = angle * Math.PI / 180, cos = Math.cos(a), sin = Math.sin(a);
        const alpha = (u,v) => atlas.data[((top + v) * atlas.width + left + u) * 4 + 3];
        const extent = Math.ceil(size * scale * Math.SQRT2 / 2);
        for (let py = Math.max(0,cy-extent); py < Math.min(height,cy+extent); py++) {
            for (let px = Math.max(0,cx-extent); px < Math.min(width,cx+extent); px++) {
                const dx = px + .5 - cx, dy = py + .5 - cy;
                const u = ((cos * dx + sin * dy) / scale + warp * Math.sin(dy / (5 * scale) + phase)) * tile / size + (tile - 1) / 2;
                const v = ((-sin * dx + cos * dy) / scale + warp * Math.cos(dx / (6 * scale) + phase)) * tile / size + (tile - 1) / 2;
                if (u < 0 || v < 0 || u >= tile - 1 || v >= tile - 1) continue;
                const ix = Math.floor(u), iy = Math.floor(v), fx = u - ix, fy = v - iy;
                const upper = alpha(ix, iy) * (1 - fx) + alpha(ix + 1, iy) * fx;
                const lower = alpha(ix, iy + 1) * (1 - fx) + alpha(ix + 1, iy + 1) * fx;
                const opacity = (upper * (1 - fy) + lower * fy) / 255;
                const offset = py * width + px;
                if (opacity <= coverage[offset]) continue;
                coverage[offset] = opacity;
                colors[offset] = color;
            }
        }
    }
    return png(width,height,(x,y) => {
        const offset = y * width + x;
        const bg = background(x,y);
        if (!coverage[offset]) return bg;
        const rgb = tint[colors[offset]];
        return bg.map((value, index) => Math.round(value + (rgb[index] - value) * coverage[offset]));
    });
}

export function iconBoard(png, texture, scale) {
    const count = randomInt(7, 11);
    const kinds = shuffle([...sampleRow(0, 4), ...sampleRow(columns, count - 6), ...sampleRow(columns * 2, 2, 6)]);
    const glyphs = positions(count).map((point, i) => ({...point, glyph:kinds[i],
        size:randomInt(28,41), angle:randomInt(-8,9), color:randomInt(palette.length),
        warp:randomInt(45,91)/100, phase:randomInt(629)/100}));
    const chosen = shuffle(glyphs.slice()).slice(0, randomInt(3,6));
    const image = render(300 * scale,150 * scale,scale,glyphs,palette,
        (x,y) => texture(Math.floor(x / scale),Math.floor(y / scale)).map(value => Math.round(value * .56 + 255 * .44)),png);
    const hints = chosen.map(({glyph}, i) => ({glyph, x:16 + 33 * i, y:15, size:21, angle:randomInt(-5,6),color:0}));
    const hintStrip = render(chosen.length * 33 * scale,30 * scale,scale,hints,[[32,42,57]],() => [252,253,255],png);
    return [{image, hint_strip:hintStrip, target_count:chosen.length}, chosen.map(({x,y}) => ({x,y}))];
}
