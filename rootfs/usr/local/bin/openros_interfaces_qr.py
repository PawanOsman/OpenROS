# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""QR codes of short texts, such as the configuration of a WireGuard client. Written after ISO/IEC 18004."""

# Check bytes per block and number of blocks for versions 1 to 40 at the lowest level of error correction.
CHECKS = (7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, *[30] * 14)
BLOCKS = (1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25)
MASKS = (lambda x, y: (x + y) % 2, lambda x, y: y % 2, lambda x, y: x % 3, lambda x, y: (x + y) % 3, lambda x, y: (x // 3 + y // 2) % 2,
         lambda x, y: x * y % 2 + x * y % 3, lambda x, y: (x * y % 2 + x * y % 3) % 2, lambda x, y: ((x + y) % 2 + x * y % 3) % 2)


def _capacity(version):
    """Data and check bytes together."""
    modules = (16 * version + 128) * version + 64
    if version > 1:
        marks = version // 7 + 2
        modules -= (25 * marks - 10) * marks - 55 + (36 if version > 6 else 0)
    return modules // 8


def _times(a, b):
    """A product in the field of the Reed-Solomon code."""
    result = 0
    for bit in range(7, -1, -1):
        result = result << 1 ^ (result >> 7) * 0x11D
        result ^= (b >> bit & 1) * a
    return result


def _generator(degree):
    result, root = [0] * (degree - 1) + [1], 1
    for _ in range(degree):
        for i in range(degree):
            result[i] = _times(result[i], root) ^ (result[i + 1] if i + 1 < degree else 0)
        root = _times(root, 2)
    return result


def _check(data, generator):
    rest = [0] * len(generator)
    for byte in data:
        factor = byte ^ rest.pop(0)
        rest.append(0)
        rest = [value ^ _times(part, factor) for value, part in zip(rest, generator)]
    return rest


def _codewords(data):
    """The smallest version that holds the data, and all its bytes in the order they are drawn."""
    for version in range(1, 41):
        blocks, checks, total = BLOCKS[version - 1], CHECKS[version - 1], _capacity(version)
        room, size = total - blocks * checks, 8 if version < 10 else 16
        if 4 + size + 8 * len(data) <= 8 * room:
            break
    else:
        raise ValueError("The text is too long for a QR code")
    bits = f"{4:04b}{len(data):0{size}b}" + "".join(f"{byte:08b}" for byte in data)
    bits += "0" * min(4, 8 * room - len(bits))
    bits += "0" * (-len(bits) % 8)
    stream = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    stream += [0xEC, 0x11] * (room - len(stream))
    stream, parts, generator = stream[:room], [], _generator(checks)
    short, length, start = blocks - total % blocks, total // blocks - checks, 0
    for number in range(blocks):
        part = stream[start:start + length + (number >= short)]
        start += len(part)
        parts.append((part, _check(part, generator)))
    mixed = [part[i] for i in range(length + 1) for part, _ in parts if i < len(part)]
    return version, mixed + [rest[i] for i in range(checks) for _, rest in parts]


def _frame(version):
    """The fixed patterns by position. Places of the format are taken too."""
    size, cells = 17 + 4 * version, {}
    for i in range(size):
        cells[6, i] = cells[i, 6] = i % 2 == 0
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for x in range(max(0, cx - 4), min(size, cx + 5)):
            for y in range(max(0, cy - 4), min(size, cy + 5)):
                cells[x, y] = max(abs(x - cx), abs(y - cy)) not in (2, 4)
    if version > 1:
        count = version // 7 + 2
        step = 26 if version == 32 else (version * 8 + count * 3 + 5) // (count * 4 - 4) * 2
        places = [6, *sorted(size - 7 - i * step for i in range(count - 1))]
        for cx in places:
            for cy in places:
                if (cx, cy) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                    for x in range(cx - 2, cx + 3):
                        for y in range(cy - 2, cy + 3):
                            cells[x, y] = max(abs(x - cx), abs(y - cy)) != 1
    if version > 6:
        rest = version
        for _ in range(12):
            rest = rest << 1 ^ (rest >> 11) * 0x1F25
        for i in range(18):
            place = size - 11 + i % 3, i // 3
            cells[place] = cells[place[::-1]] = bool((version << 12 | rest) >> i & 1)
    return size, cells


def _format(cells, size, mask):
    data = rest = 1 << 3 | mask
    for _ in range(10):
        rest = rest << 1 ^ (rest >> 9) * 0x537
    bits = (data << 10 | rest) ^ 0x5412
    near = [(8, i) for i in range(6)] + [(8, 7), (8, 8), (7, 8)] + [(14 - i, 8) for i in range(9, 15)]
    far = [(size - 1 - i, 8) for i in range(8)] + [(8, size - 15 + i) for i in range(8, 15)]
    for places in (near, far):
        for i, place in enumerate(places):
            cells[place] = bool(bits >> i & 1)
    cells[8, size - 8] = True


def _penalty(rows):
    """How hard the pattern is to read."""
    size, result = len(rows), 0
    for lines in (rows, ["".join(row[x] for row in rows) for x in range(size)]):
        for line in lines:
            run = 1
            for i in range(1, size + 1):
                if i < size and line[i] == line[i - 1]:
                    run += 1
                else:
                    result, run = result + (run - 2 if run > 4 else 0), 1
            result += 40 * sum(line.startswith(finder, i) for i in range(size) for finder in ("10111010000", "00001011101"))
    result += 3 * sum(rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1] for y in range(size - 1) for x in range(size - 1))
    dark = sum(row.count("1") for row in rows)
    return result + 10 * (abs(dark * 20 - size * size * 10) // (size * size))


def draw(text, mask=None):
    """The rows of the code as strings of 1 for dark and 0 for light. Without a mask the best one is chosen."""
    version, stream = _codewords(text.encode())
    size, fixed = _frame(version)
    _format(fixed, size, 0)
    places = []
    for right in range(size - 1, 0, -2):
        right -= right <= 6
        upward = (size - 1 - right) // 2 % 2 == 0 if right > 6 else (size - 2 - right) // 2 % 2 == 0
        for step in range(size):
            y = size - 1 - step if upward else step
            places += [(x, y) for x in (right, right - 1) if (x, y) not in fixed]
    bits = "".join(f"{byte:08b}" for byte in stream)
    bits += "0" * (len(places) - len(bits))
    best = None
    for number in range(8) if mask is None else (mask,):
        cells = dict(fixed)
        _format(cells, size, number)
        for (x, y), bit in zip(places, bits):
            cells[x, y] = (bit == "1") != (MASKS[number](x, y) == 0)
        rows = ["".join("1" if cells[x, y] else "0" for x in range(size)) for y in range(size)]
        score = _penalty(rows) if mask is None else 0
        if best is None or score < best[0]:
            best = score, rows
    return best[1]
