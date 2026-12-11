import assert from 'node:assert/strict';
import { PNG } from 'pngjs';
import { makeBoard, matches } from '../node/boards.mjs';

const width = 300;
const height = 150;
const color = 120;
const plain = Math.round((color * 3 + 245) / 4);
const background = Buffer.alloc(width * height * 3, color);
for (const mode of ['slider', 'slider-v2']) {
    for (let sample = 0; sample < 12; sample++) {
        const [puzzle, answer] = makeBoard(mode, background);
        assert.equal(puzzle.size, mode === 'slider-v2' ? 46 : 44);
        const image = PNG.sync.read(Buffer.from(puzzle.image, 'base64'));
        const regions = [];
        for (let x = 0; x < width; x++) {
            let altered = false;
            for (let y = 0; y < height; y++) {
                if (image.data[(y * width + x) * 4] !== plain) { altered = true; break; }
            }
            if (!altered) continue;
            const last = regions.at(-1);
            if (last && x - last.end < 8) last.end = x;
            else regions.push({start: x, end: x});
        }
        assert.equal(regions.length, 2, mode);
        const actual = regions.find(({start, end}) => start <= answer + puzzle.size / 2 && end >= answer + puzzle.size / 2);
        assert.ok(actual, mode + ' has a visible gap at the server answer');
        const distraction = regions.find(region => region !== actual);
        const wrong = (distraction.start + distraction.end - puzzle.size) / 2;
        assert.ok(!matches(mode, answer, wrong), mode + ' rejects the distractor');
        assert.ok(matches(mode, answer, answer), mode + ' accepts the real gap');
        assert.deepEqual(Object.keys(puzzle).sort(), (mode === 'slider' ?
            ['image', 'piece', 'size', 'tilt', 'y'] : ['bend', 'image', 'piece', 'size', 'tilt', 'y']));
    }
}
const [tinted] = makeBoard('slider', background, 6);
const board = PNG.sync.read(Buffer.from(tinted.image, 'base64'));
const tile = PNG.sync.read(Buffer.from(tinted.piece, 'base64'));
const index = tile.data.findIndex((byte, i) => i % 4 === 3 && byte === 255);
assert.ok(index > 0);
assert.deepEqual(tile.data.subarray(index - 3,index + 1), board.data.subarray(0,4));
console.log('Both slider modes render two gaps and accept only the matching gap.');
