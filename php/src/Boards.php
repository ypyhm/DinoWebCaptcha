<?php
declare(strict_types=1);

final class Boards
{
    private const WIDTH = 300;
    private const HEIGHT = 150;
    private const INK = "\x1b\x33\x55";

    private static function asset(string $name): array
    {
        static $assets = [];
        return $assets[$name] ??= json_decode(file_get_contents(dirname(__DIR__, 2) . '/shared/' . $name . '.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    private static function png(int $width, int $height, callable $pixel, bool $alpha = false): string
    {
        $rows = '';
        for ($y = 0; $y < $height; $y++) {
            $rows .= "\0";
            for ($x = 0; $x < $width; $x++) $rows .= $pixel($x, $y);
        }
        $chunk = static fn (string $name, string $data): string =>
            pack('N', strlen($data)) . $name . $data . pack('N', crc32($name . $data));
        $header = pack('NNCCCCC', $width, $height, 8, $alpha ? 6 : 2, 0, 0, 0);
        return base64_encode("\x89PNG\r\n\x1a\n" . $chunk('IHDR', $header) .
            $chunk('IDAT', gzcompress($rows)) . $chunk('IEND', ''));
    }

    public static function make(string $mode, string $rgb = '', int $scatter = 0): array
    {
        if ($mode === 'click') return [(object)[], true];
        $a = random_int(0, 99);
        $b = random_int(0, 99);
        $original = static function (int $x, int $y) use ($a, $b, $rgb): string {
            if (strlen($rgb) === self::WIDTH * self::HEIGHT * 3) {
                $at = ($y * self::WIDTH + $x) * 3;
                return chr(intdiv(ord($rgb[$at]) * 3 + 247, 4)) . chr(intdiv(ord($rgb[$at+1]) * 3 + 247, 4)) .
                    chr(intdiv(ord($rgb[$at+2]) * 3 + 247, 4));
            }
            $shade = (int)round(17 * sin(($x + $a) / 23) + 16 * cos(($y + $b) / 16));
            return chr(143 + $shade) . chr(185 + $shade) . chr(205 + (int)round($shade / 2));
        };
        $texture = static function (int $x, int $y) use ($a, $b, $original, $scatter): string {
            if (!$scatter) return $original($x, $y);
            $spread = $scatter * 2 + 1;
            $sx = max(0, min(self::WIDTH - 1, $x + ($x*37 + $y*61 + $a) % $spread - $scatter));
            $sy = max(0, min(self::HEIGHT - 1, $y + ($x*61 + $y*13 + $b) % $spread - $scatter));
            return $original($sx, $sy);
        };
        if ($mode === 'slider' || $mode === 'slider-v2') {
            $x = random_int(58, 255);
            $bend = $mode === 'slider-v2' ? random_int(32, 57) : 0;
            $y = $bend ? random_int(79, 101) : random_int(30, 97);
            $size = 32;
            $t = $x / (self::WIDTH - $size);
            $top = $y - $bend * 4 * $t * (1 - $t);
            $angle = atan(-$bend * 4 * (1 - 2 * $t) / (self::WIDTH - $size));
            $cos = cos($angle);
            $sin = sin($angle);
            $masks = self::asset('slider-masks');
            $mask = $masks[array_rand($masks)];
            $inside = static fn ($u, $v) => $u >= 0 && $u < $size && $v >= 0 && $v < $size &&
                $mask[(int)($v * 48 / $size)][(int)($u * 48 / $size)] === '1';
            $image = self::png(self::WIDTH, self::HEIGHT, static function ($px, $py) use ($x, $top, $size, $inside, $cos, $sin, $texture) {
                $dx = $px + .5 - $x - $size / 2;
                $dy = $py + .5 - $top - $size / 2;
                return abs($dx) < $size && abs($dy) < $size &&
                    $inside($cos * $dx + $sin * $dy + $size / 2, -$sin * $dx + $cos * $dy + $size / 2)
                    ? self::INK : $texture($px, $py);
            });
            $piece = self::png($size, $size, static function ($px, $py) use ($original, $x, $top, $size, $cos, $sin, $inside) {
                if (!$inside($px + .5, $py + .5)) return "\0\0\0\0";
                $dx = $px + .5 - $size / 2;
                $dy = $py + .5 - $size / 2;
                return $original((int)floor($x + $size / 2 + $cos * $dx - $sin * $dy),
                    (int)floor($top + $size / 2 + $sin * $dx + $cos * $dy)) . "\xff";
            }, true);
            return [compact('image', 'piece', 'y', 'size') + ($bend ? ['bend' => $bend] : []), $x];
        }
        if ($mode === 'curve') {
            $bend = random_int(19, 54) * (random_int(0, 1) === 0 ? -1 : 1);
            $image = self::png(self::WIDTH, self::HEIGHT, static function (int $x, int $y) use ($bend, $texture): string {
                $u = ($x - 20) / 260;
                return $u >= 0 && $u <= 1 && abs($y - 75 - $bend * 4 * $u * (1 - $u)) < 2 ? self::INK : $texture($x, $y);
            });
            return [['image' => $image], $bend];
        }
        $icon = $mode === 'icon';
        $names = $icon ? self::asset('icon-names') : [];
        $tiles = self::asset($icon ? 'slider-masks' : 'glyphs');
        $letters = array_keys($icon ? $names : $tiles);
        shuffle($letters);
        $order = range(0, 7);
        shuffle($order);
        $targets = array_slice($order, 0, 3);
        $image = self::png(self::WIDTH, self::HEIGHT, static function (int $x, int $y) use ($letters, $tiles, $icon, $texture): string {
            $tile = $tiles[$letters[intdiv($y, 75) * 4 + intdiv($x, 75)]];
            if ($icon) {
                $dx = $x % 75 - 13;
                $dy = $y % 75 - 13;
                return $dx >= 0 && ($tile[$dy][$dx] ?? '0') === '1' ? self::INK : $texture($x, $y);
            }
            $gx = (int)floor(($x % 75 - 20) / 5);
            $gy = (int)floor(($y % 75 - 20) / 5);
            return $gx >= 0 && $gx < 7 && $gy >= 0 && $gy < 7 && $tile[$gy][$gx] === '1' ? self::INK : $texture($x, $y);
        });
        return [['image' => $image, 'prompt' => array_map(static fn ($i) => $icon ? $names[$letters[$i]] : $letters[$i], $targets)], $targets];
    }

    public static function matches(string $mode, mixed $expected, mixed $answer): bool
    {
        if ($mode === 'click') return $answer === true;
        if ($mode === 'slider' || $mode === 'slider-v2' || $mode === 'curve') return (is_int($answer) || is_float($answer)) && is_finite((float)$answer) && abs($answer - $expected) <= 2.5;
        if (!is_array($answer) || count($answer) !== count($expected)) return false;
        foreach ($answer as $index => $point) {
            $x = $point->x ?? null;
            $y = $point->y ?? null;
            if (!is_int($x) || !is_int($y) || $x < 0 || $x >= self::WIDTH || $y < 0 || $y >= self::HEIGHT) return false;
            $target = $expected[$index];
            if ($mode === 'text' && is_array($target)) {
                if (($x - $target['x']) ** 2 + ($y - $target['y']) ** 2 > 25 ** 2) return false;
            } elseif (intdiv($y, 75) * 4 + intdiv($x, 75) !== $target) return false;
        }
        return true;
    }
}
