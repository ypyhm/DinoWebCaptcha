import { randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { PNG } from 'pngjs';

const metadata = JSON.parse(readFileSync(new URL('../shared/text-glyphs.json', import.meta.url), 'utf8'));
const size = metadata.size;
export const textHintCell = 52;
export const textHintInset = 8;
const palette = [[27, 51, 85], [69, 38, 96], [27, 72, 61], [105, 47, 32]];
const custom = process.env.DINO_GLYPHS;
const atlas = custom ? bitmapAtlas(JSON.parse(readFileSync(custom, 'utf8'))) : {
    ...PNG.sync.read(readFileSync(new URL('../shared/text-glyphs.png', import.meta.url))),
    characters: [...metadata.characters], families: metadata.families.length,
};

if (atlas.width !== atlas.characters.length * size || atlas.height !== atlas.families * size) {
    throw new Error('Unexpected text glyph atlas dimensions');
}

export const textCharacters = Object.freeze(atlas.characters);

function bitmapAtlas(glyphs) {
    const characters = Object.keys(glyphs).filter(name => [...name].length === 1 && Array.isArray(glyphs[name]) &&
        glyphs[name].length === 7 && glyphs[name].every(row => /^[01]{7}$/.test(row)));
    if (characters.length < 8) throw new Error('DINO_GLYPHS must contain at least eight valid glyphs');
    const width = size * characters.length;
    const data = Buffer.alloc(width * size * 4);
    for (const [index, char] of characters.entries()) {
        const fill = (x, y) => glyphs[char][Math.floor((y - 4) / 5)]?.[Math.floor((x - 4) / 5)] === '1' ? 255 : 0;
        for (let y = 0; y < size; y++) {
            for (let x = 0; x < size; x++) {
                const position = (y * width + index * size + x) * 4;
                const solid = fill(x, y);
                data[position] = solid;
                if (!solid) data[position + 3] = Math.max(fill(x - 2, y), fill(x + 2, y), fill(x, y - 2), fill(x, y + 2));
            }
        }
    }
    return {width, height: size, data, characters, families: 1};
}

function shuffle(values) {
    for (let index = values.length - 1; index > 0; index--) {
        const other = randomInt(index + 1);
        [values[index], values[other]] = [values[other], values[index]];
    }
    return values;
}

export function placeTextGlyphs(count) {
    for (let retry = 0; retry < 8; retry++) {
        const positions = [];
        for (let attempt = 0; attempt < 240 && positions.length < count; attempt++) {
            const x = randomInt(30, 270), y = randomInt(30, 120);
            if (positions.every(point => (point.x - x) ** 2 + (point.y - y) ** 2 >= 51 ** 2)) positions.push({x, y});
        }
        if (positions.length === count) return positions;
    }
    return shuffle([37, 112].flatMap(y => [32, 91, 150, 209, 268].map(x => ({
        x: x + randomInt(-1, 2), y: y + randomInt(-7, 8),
    })))).slice(0, count);
}

function opacity(glyph, x, y) {
    const left = Math.floor(x);
    const top = Math.floor(y);
    if (left < 0 || top < 0 || left >= size - 1 || top >= size - 1) return 0;
    const col = x - left;
    const row = y - top;
    const at = ((glyph.top + top) * atlas.width + glyph.left + left) * 4 + glyph.channel;
    const next = at + atlas.width * 4;
    const upper = atlas.data[at] * (1 - col) + atlas.data[at + 4] * col;
    const lower = atlas.data[next] * (1 - col) + atlas.data[next + 4] * col;
    return (upper * (1 - row) + lower * row) / 255;
}

export function renderTextGlyphs(letters, positions, background, {width = 300, height = 150, hint = false} = {}) {
    const reach = hint ? 23 : 29;
    const distortion = hint ? 0.45 : 1;
    const families = shuffle(Array.from({length: atlas.families}, (_, index) => index));
    const outline = new Set(hint ? [] : shuffle(letters.map((_, index) => index)).slice(0, randomInt(2, 4)));
    const glyphs = letters.map((letter, index) => {
        const angle = randomInt(-23, 24) * Math.PI / 180;
        const shear = randomInt(-12, 13) / 100;
        const frequency = randomInt(7, 12);
        const xPhase = randomInt(628) / 100, yPhase = randomInt(628) / 100;
        const amplitudeX = randomInt(16, 36) / 10, amplitudeY = randomInt(14, 32) / 10;
        const wave = (coordinate, phase, amplitude) => amplitude * (Math.sin(coordinate / frequency + phase) - Math.sin(phase));
        const warpX = Array.from({length: reach * 2 + 1}, (_, y) => {
            const v = y - reach;
            return distortion * (wave(v, xPhase, amplitudeX) + shear * v);
        });
        const warpY = Array.from({length: reach * 2 + 1}, (_, x) => distortion * wave(x - reach, yPhase, amplitudeY));
        const scale = (hint ? 0.55 : 1) * randomInt(91, 107) / 100;
        return {cos: Math.cos(angle) / scale, sin: Math.sin(angle) / scale, warpX, warpY,
            top: families[index % families.length] * size, left: textCharacters.indexOf(letter) * size,
            channel: outline.has(index) ? 3 : 0, ink: palette[randomInt(palette.length)]};
    });

    const coverage = new Uint8Array(width * height);
    const glyphIndex = new Uint8Array(width * height);
    for (const [index, glyph] of glyphs.entries()) {
        const center = positions[index];
        for (let y = -reach; y <= reach; y++) {
            for (let x = -reach; x <= reach; x++) {
                const dx = x + glyph.warpX[y + reach];
                const dy = y + glyph.warpY[x + reach];
                const alpha = Math.round(255 * opacity(glyph, size / 2 + glyph.cos * dx + glyph.sin * dy,
                    size / 2 - glyph.sin * dx + glyph.cos * dy));
                const at = (center.y + y) * width + center.x + x;
                if (alpha > coverage[at]) {
                    coverage[at] = alpha;
                    glyphIndex[at] = index;
                }
            }
        }
    }

    return (x, y) => {
        const at = y * width + x;
        const alpha = coverage[at] / 255;
        const rgb = background(x, y);
        if (alpha === 0) return rgb;
        const glyph = glyphs[glyphIndex[at]];
        const light = rgb[0] * 0.2126 + rgb[1] * 0.7152 + rgb[2] * 0.0722;
        const ink = light >= 121 ? glyph.ink : [249, 244, 224];
        return rgb.map((channel, index) => Math.round(channel + (ink[index] - channel) * alpha));
    };
}
