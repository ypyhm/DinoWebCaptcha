<?php
declare(strict_types=1);

final class Boards
{
    private static function close(mixed $value, mixed $expected, float $tolerance): bool
    {
        return (is_int($value) || is_float($value)) && abs($value - $expected) <= $tolerance;
    }

    public static function matches(string $mode, mixed $expected, mixed $answer): bool
    {
        if ($mode === 'slider' || $mode === 'slider-v2') return self::close($answer, $expected, 1.25);
        if ($mode === 'curve') {
            return is_array($answer) && count($answer) === 2 &&
                self::close($answer[0], $expected[0], 2) && self::close($answer[1], $expected[1], 2);
        }
        if (!is_array($answer) || count($answer) !== count($expected)) return false;
        foreach ($answer as $i => $point) {
            $x = $point->x ?? null;
            $y = $point->y ?? null;
            if (!is_int($x) || !is_int($y) || $x < 0 || $x >= 300 || $y < 0 || $y >= 150) return false;
            if (($x - $expected[$i]['x']) ** 2 + ($y - $expected[$i]['y']) ** 2 > 625) return false;
        }
        return true;
    }
}
