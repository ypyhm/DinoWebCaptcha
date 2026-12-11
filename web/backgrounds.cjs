'use strict';

const {randomInt} = require('node:crypto');
const {readdirSync, readFileSync, statSync} = require('node:fs');
const {isAbsolute, join} = require('node:path');
const {PNG} = require('pngjs');
const jpeg = require('jpeg-js');

const signature = Buffer.from('89504e470d0a1a0a', 'hex');
const listings = new Map();
const cached = new Map();
const maxBytes = 6 * 1024 * 1024;

function decodeBackground(data) {
    let image;
    if (data.subarray(0, 8).equals(signature)) {
        const w = data.readUInt32BE(16), h = data.readUInt32BE(20);
        if (w * h > 4200000 || w < 32 || h < 32) throw new Error('Invalid PNG dimensions');
        image = PNG.sync.read(data);
    } else if (data[0] === 255 && data[1] === 216) {
        image = jpeg.decode(data, {maxResolutionInMP:4, maxMemoryUsageInMB:64, useTArray:true});
    } else throw new Error('Unsupported background format');
    if (image.width < 32 || image.height < 32) throw new Error('Background is too small');
    const rgb = Buffer.alloc(300 * 150 * 3);
    const w = Math.min(image.width, image.height * 2), h = w / 2;
    for (let y = 0; y < 150; y++) {
        for (let x = 0; x < 300; x++) {
            const sx = Math.floor((image.width - w) / 2 + x * w / 300);
            const sy = Math.floor((image.height - h) / 2 + y * h / 150);
            const from = (sy * image.width + sx) * 4, to = (y * 300 + x) * 3;
            const alpha = image.data[from + 3] / 255;
            for (let c = 0; c < 3; c++) rgb[to + c] = Math.round(image.data[from + c] * alpha + 245 * (1 - alpha));
        }
    }
    return rgb;
}

function pickFrom(directory) {
    if (!directory || !isAbsolute(directory)) return undefined;
    let list = listings.get(directory);
    if (!list || list.until <= Date.now()) {
        let names = [];
        try {
            names = readdirSync(directory, {withFileTypes:true})
                .filter(entry => entry.isFile() && /\.(png|jpe?g)$/i.test(entry.name)).map(entry => entry.name);
        } catch {}
        listings.set(directory, list = {names, until:Date.now() + 15000});
    }
    const {names} = list;
    if (!names.length) return undefined;
    const first = randomInt(names.length);
    for (let i = 0; i < Math.min(names.length, 4); i++) {
        const file = join(directory, names[(first + i) % names.length]);
        try {
            const stats = statSync(file);
            if (!stats.isFile() || stats.size > maxBytes) continue;
            const stamp = stats.mtimeMs + ':' + stats.size;
            const old = cached.get(file);
            if (old?.stamp === stamp) return old.rgb;
            const rgb = decodeBackground(readFileSync(file));
            cached.delete(file);
            if (cached.size >= 16) cached.delete(cached.keys().next().value);
            cached.set(file, {stamp, rgb});
            return rgb;
        } catch {}
    }
}

function backgroundFor(db, id, mode) {
    const directory = process.env.DINO_DEMO_BACKGROUND_DIR;
    if (directory && id && db.prepare('SELECT 1 FROM challenge_scope_v9 JOIN demo_sites USING(site_key) WHERE id=?').get(id)) {
        const iconDirectory = process.env.DINO_DEMO_ICON_BACKGROUND_DIR || join(directory, 'shape-landscape');
        const rgb = (mode === 'icon' ? pickFrom(iconDirectory) : undefined) ?? pickFrom(directory);
        if (rgb) return rgb;
    }
    return db.prepare('SELECT rgb FROM backgrounds ORDER BY random() LIMIT 1').get()?.rgb;
}

module.exports = {backgroundFor, decodeBackground};
