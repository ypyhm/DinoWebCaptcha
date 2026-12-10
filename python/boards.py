def close(value, expected, tolerance):
    return type(value) in (int, float) and abs(value - expected) <= tolerance


def matches(mode, expected, answer):
    if mode in ("slider", "slider-v2"):
        return close(answer, expected, 1.25)
    if mode == "curve":
        return isinstance(answer, list) and len(answer) == 2 and all(
            close(value, target, 2) for value, target in zip(answer, expected))
    if not isinstance(answer, list) or len(answer) != len(expected):
        return False
    for point, target in zip(answer, expected):
        if not isinstance(point, dict):
            return False
        x, y = point.get("x"), point.get("y")
        if type(x) is not int or type(y) is not int or not (0 <= x < 300 and 0 <= y < 150):
            return False
        if (x - target["x"]) ** 2 + (y - target["y"]) ** 2 > 625:
            return False
    return True
