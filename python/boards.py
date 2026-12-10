import base64
import json
from math import atan, cos, floor, sin
from pathlib import Path
from secrets import SystemRandom
import struct
import zlib

rng = SystemRandom()
glyphs = json.loads((Path(__file__).resolve().parents[1] / "shared/glyphs.json").read_text("utf-8"))
SHARED = Path(__file__).resolve().parents[1] / "shared"
MASKS = json.loads((SHARED / "slider-masks.json").read_text("utf-8"))
ICONS = json.loads((SHARED / "icon-names.json").read_text("utf-8"))
SLIDER_MASKS = list(MASKS.values())
WIDTH, HEIGHT = 300, 150
INK = (27, 51, 85)


def png(width, height, pixel, alpha=False):
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            rows.extend(pixel(x, y))

    def chunk(name, data):
        body = name + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    header = struct.pack(">IIBBBBB", width, height, 8, 6 if alpha else 2, 0, 0, 0)
    image = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
    return base64.b64encode(image).decode("ascii")


def make_board(mode, rgb=None, scatter=0):
    if mode == "click":
        return {}, True
    a, b = rng.randrange(100), rng.randrange(100)

    def original(x, y):
        if rgb and len(rgb) == WIDTH * HEIGHT * 3:
            at = (y * WIDTH + x) * 3
            return tuple((value * 3 + 247) // 4 for value in rgb[at:at + 3])
        shade = round(17 * sin((x + a) / 23) + 16 * cos((y + b) / 16))
        return 143 + shade, 185 + shade, 205 + round(shade / 2)

    def texture(x, y):
        if not scatter:
            return original(x, y)
        spread = scatter * 2 + 1
        sx = min(WIDTH - 1, max(0, x + (x * 37 + y * 61 + a) % spread - scatter))
        sy = min(HEIGHT - 1, max(0, y + (x * 61 + y * 13 + b) % spread - scatter))
        return original(sx, sy)

    if mode in ("slider", "slider-v2"):
        x, size = rng.randrange(58, 256), 32
        bend = rng.randrange(32, 58) if mode == "slider-v2" else 0
        y = rng.randrange(79, 102) if bend else rng.randrange(30, 98)
        t = x / (WIDTH - size)
        top = y - bend * 4 * t * (1 - t)
        angle = atan(-bend * 4 * (1 - 2 * t) / (WIDTH - size))
        cosine, sine = cos(angle), sin(angle)
        mask = rng.choice(SLIDER_MASKS)

        def inside(u, v):
            return 0 <= u < size and 0 <= v < size and mask[int(v * 48 / size)][int(u * 48 / size)] == "1"

        def cutout(px, py):
            dx, dy = px + .5 - x - size / 2, py + .5 - top - size / 2
            if abs(dx) < size and abs(dy) < size and inside(cosine * dx + sine * dy + size / 2, -sine * dx + cosine * dy + size / 2):
                return INK
            return texture(px, py)

        def piece(px, py):
            if not inside(px + .5, py + .5):
                return (0, 0, 0, 0)
            dx, dy = px + .5 - size / 2, py + .5 - size / 2
            return (*original(floor(x + size / 2 + cosine * dx - sine * dy),
                              floor(top + size / 2 + sine * dx + cosine * dy)), 255)

        board = {"image": png(WIDTH, HEIGHT, cutout), "piece": png(size, size, piece, alpha=True), "y": y, "size": size}
        if bend:
            board["bend"] = bend
        return board, x
    if mode == "curve":
        bend = rng.choice((-1, 1)) * rng.randrange(19, 55)

        def curve(x, y):
            u = (x - 20) / 260
            return INK if 0 <= u <= 1 and abs(y - 75 - bend * 4 * u * (1 - u)) < 2 else texture(x, y)

        return {"image": png(WIDTH, HEIGHT, curve)}, bend
    icon = mode == "icon"
    letters = rng.sample(list(ICONS if icon else glyphs), 8)
    targets = rng.sample(range(8), 3)

    def grid(x, y):
        label = letters[y // 75 * 4 + x // 75]
        if icon:
            dx, dy = x % 75 - 13, y % 75 - 13
            return INK if 0 <= dx < 48 and 0 <= dy < 48 and MASKS[label][dy][dx] == "1" else texture(x, y)
        gx, gy = (x % 75 - 20) // 5, (y % 75 - 20) // 5
        glyph = glyphs[label]
        return INK if 0 <= gx < 7 and 0 <= gy < 7 and glyph[gy][gx] == "1" else texture(x, y)

    return {"image": png(WIDTH, HEIGHT, grid), "prompt": [ICONS[letters[i]] if icon else letters[i] for i in targets]}, targets


def matches(mode, expected, answer):
    if mode == "click":
        return answer is True
    if mode in ("slider", "slider-v2", "curve"):
        return type(answer) in (int, float) and abs(answer - expected) <= 2.5
    if not isinstance(answer, list) or len(answer) != len(expected):
        return False
    for point, target in zip(answer, expected):
        if not isinstance(point, dict):
            return False
        x, y = point.get("x"), point.get("y")
        if type(x) is not int or type(y) is not int or not (0 <= x < WIDTH and 0 <= y < HEIGHT):
            return False
        if mode == "text" and isinstance(target, dict):
            if (x - target["x"]) ** 2 + (y - target["y"]) ** 2 > 25 ** 2:
                return False
        elif y // 75 * 4 + x // 75 != target:
            return False
    return True
