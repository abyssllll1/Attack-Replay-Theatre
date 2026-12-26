"""A small QR code generator, so the project needs no extra library.

Byte mode, error correction level M, versions 1 to 6 (up to 106 characters),
which is enough for the address of the class battle.
"""
from __future__ import annotations

# version: (error correction codewords per block, blocks, data codewords per block)
SIZES = {1: (10, 1, 16), 2: (16, 1, 28), 3: (26, 1, 44), 4: (18, 2, 32), 5: (24, 2, 43), 6: (16, 4, 27)}

EXP, LOG = [1] * 512, [0] * 256             # powers of 2 in the field GF(256)
for _i in range(1, 512):
    EXP[_i] = (EXP[_i - 1] << 1) ^ (0x11D if EXP[_i - 1] & 128 else 0)
for _i in range(255):
    LOG[EXP[_i]] = _i


def _times(a: int, b: int) -> int:
    return EXP[LOG[a] + LOG[b]] if a and b else 0


def _correction(data: list[int], count: int) -> list[int]:
    """Reed-Solomon check bytes: they let a phone read a damaged code."""
    generator = [1]
    for i in range(count):
        longer = generator + [0]
        for j, value in enumerate(generator):
            longer[j + 1] ^= _times(value, EXP[i])
        generator = longer
    rest = data + [0] * count
    for i in range(len(data)):
        factor = rest[i]
        for j, value in enumerate(generator):
            rest[i + j] ^= _times(value, factor)
    return rest[len(data):]


def _codewords(text: bytes, version: int) -> list[int]:
    check, blocks, size = SIZES[version]
    bits = "0100" + f"{len(text):08b}" + "".join(f"{b:08b}" for b in text)
    room = blocks * size * 8
    bits += "0" * min(4, room - len(bits))
    bits += "0" * (-len(bits) % 8)
    data = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    data += [(0xEC, 0x11)[i % 2] for i in range(blocks * size - len(data))]
    parts = [data[i * size:(i + 1) * size] for i in range(blocks)]
    checks = [_correction(p, check) for p in parts]
    return [p[i] for i in range(size) for p in parts] + [c[i] for i in range(check) for c in checks]


MASKS = (lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3,
         lambda r, c: (r // 2 + c // 3) % 2, lambda r, c: r * c % 2 + r * c % 3,
         lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2)


def _format_bits(mask: int) -> int:
    value = rest = mask                     # level M is 00, so only the mask is left
    rest <<= 10
    for i in range(4, -1, -1):
        if rest >> (i + 10) & 1:
            rest ^= 0x537 << i
    return (value << 10 | rest) ^ 0x5412


def _penalty(grid) -> int:
    """The standard's score for patterns that are hard to scan."""
    size, score = len(grid), 0
    for lines in (grid, list(zip(*grid))):
        for line in lines:
            text = "".join(map(str, line))
            run = 1
            for a, b in zip(text, text[1:] + "x"):
                if a == b:
                    run += 1
                    continue
                score += run - 2 if run >= 5 else 0
                run = 1
            for i in range(size - 10):
                score += 40 * (text[i:i + 11] in ("10111010000", "00001011101"))
    score += 3 * sum(grid[r][c] == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]
                     for r in range(size - 1) for c in range(size - 1))
    dark = sum(map(sum, grid)) * 100 / size ** 2
    return score + 10 * int(abs(dark - 50) // 5)


def encode(text: str) -> list[str]:
    """Return the code as rows of "0" and "1", without the white border."""
    raw = text.encode()
    version = next((v for v, (_, blocks, size) in SIZES.items() if len(raw) + 2 <= blocks * size), None)
    if version is None:
        raise ValueError("the text is too long for this QR code")
    size = 17 + 4 * version
    fixed: dict[tuple[int, int], int] = {}

    for row, col in ((0, 0), (0, size - 7), (size - 7, 0)):          # corner squares
        for r in range(-1, 8):
            for c in range(-1, 8):
                if 0 <= row + r < size and 0 <= col + c < size:
                    ring = max(abs(r - 3), abs(c - 3))
                    fixed[row + r, col + c] = int(ring not in (2, 4))
    for i in range(8, size - 8):                                      # dotted lines
        fixed[6, i] = fixed[i, 6] = (i + 1) % 2
    if version > 1:                                                   # small square
        middle = size - 7
        for r in range(-2, 3):
            for c in range(-2, 3):
                fixed[middle + r, middle + c] = int(max(abs(r), abs(c)) != 1)
    fixed[size - 8, 8] = 1

    # Two copies of the format, bit 0 first.
    first = [(r, 8) for r in (0, 1, 2, 3, 4, 5, 7, 8)] + [(8, c) for c in (7, 5, 4, 3, 2, 1, 0)]
    second = [(8, size - 1 - i) for i in range(8)] + [(size - 7 + i, 8) for i in range(7)]
    reserved = {*fixed, *first, *second}

    bits = [b >> i & 1 for b in _codewords(raw, version) for i in range(7, -1, -1)] + [0] * 7
    cells, up = [], True
    for right in [c for c in range(size - 1, 0, -2) if c > 6] + [5, 3, 1]:
        for r in range(size - 1, -1, -1) if up else range(size):
            cells += [(r, c) for c in (right, right - 1) if (r, c) not in reserved]
        up = not up

    best = None
    for mask, rule in enumerate(MASKS):
        grid = [[0] * size for _ in range(size)]
        for (r, c), value in fixed.items():
            grid[r][c] = value
        for (r, c), bit in zip(cells, bits):
            grid[r][c] = bit ^ (rule(r, c) == 0)
        for i in range(15):
            for r, c in (first[i], second[i]):
                grid[r][c] = _format_bits(mask) >> i & 1
        score = _penalty(grid)
        if best is None or score < best[0]:
            best = score, grid
    return ["".join(map(str, row)) for row in best[1]]
