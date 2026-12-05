"""Pure-Python ISO/IEC 18004 QR Code generator (Versions 1-7, ECC Level M, Byte mode).

Generates SVG strings and high-contrast PNG images (using Pillow when available,
with pure-Python uncompressed PNG fallback) without requiring external QR packages.
"""

import io
import struct
import zlib

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _EXP[_i + 255] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        # Multiply poly by (x - alpha^i), i.e. [1, alpha^i] in GF(256)
        nxt = [0] * (len(poly) + 1)
        root = _EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator_poly(ec_count)
    res = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data):]


# Version specs for Error Correction Level M (1..7)
# (version, size, total_data_bytes, num_blocks, data_per_block, ec_per_block, align_centers)
_VERSION_SPECS_M = [
    (1, 21, 16, 1, 16, 10, []),
    (2, 25, 28, 1, 28, 16, [6, 18]),
    (3, 29, 44, 1, 44, 26, [6, 22]),
    (4, 33, 64, 2, 32, 18, [6, 26]),
    (5, 37, 86, 2, 43, 24, [6, 30]),
    (6, 41, 108, 4, 27, 16, [6, 34]),
    (7, 45, 124, 4, 31, 18, [6, 22, 38]),
]


def _pick_version(payload_len: int):
    for spec in _VERSION_SPECS_M:
        ver, _, total_data, *_ = spec
        # Byte mode overhead: 4 bits mode + 8 bits length (ver 1..9) + 4 bits min terminator?
        # Terminator can be truncated if exact fit, so max bytes = floor((total_data*8 - 12)/8) = total_data - 2
        if payload_len <= total_data - 2:
            return spec
    raise ValueError(f"Text too long ({payload_len} bytes); max supported is 122 bytes.")


def _encode_data_bits(payload: bytes, total_data_bytes: int) -> list[int]:
    bits: list[int] = []

    def push(val: int, width: int):
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(payload), 8)
    for b in payload:
        push(b, 8)

    cap_bits = total_data_bytes * 8
    term = min(4, cap_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = []
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        codewords.append(byte)

    pad_bytes = (0xEC, 0x11)
    idx = 0
    while len(codewords) < total_data_bytes:
        codewords.append(pad_bytes[idx & 1])
        idx += 1
    return codewords


def _bch_format_bits(ec_bits: int, mask_id: int) -> int:
    # ec_bits for M is 0b00
    data = (ec_bits << 3) | mask_id
    rem = data << 10
    poly = 0b10100110111
    for bit in range(14, 9, -1):
        if rem & (1 << bit):
            rem ^= poly << (bit - 10)
    raw = (data << 10) | rem
    return raw ^ 0b101010000010010


def _bch_version_bits(version: int) -> int:
    rem = version << 12
    poly = 0b1111100100101
    for bit in range(17, 11, -1):
        if rem & (1 << bit):
            rem ^= poly << (bit - 12)
    return (version << 12) | rem


def _build_base_matrix(version: int, size: int, align_centers: list[int]):
    mat = [[None] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: bool):
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = val
            is_func[r][c] = True

    def place_finder(top: int, left: int):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_func(r, c, False)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_func(r, c, True)
                else:
                    set_func(r, c, False)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        val = (i % 2 == 0)
        if not is_func[6][i]:
            set_func(6, i, val)
        if not is_func[i][6]:
            set_func(i, 6, val)

    # Alignment patterns
    for r0 in align_centers:
        for c0 in align_centers:
            if is_func[r0][c0]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0))
                    set_func(r0 + dr, c0 + dc, val)

    # Dark module
    set_func(4 * version + 9, 8, True)

    # Reserve format info areas
    for i in range(9):
        if i != 6:
            set_func(8, i, False)
            set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
    for i in range(7):
        set_func(size - 1 - i, 8, False)

    # Version info (V >= 7)
    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    return mat, is_func


def _apply_data(mat, is_func, size: int, bit_stream: list[int]):
    idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    bit = bit_stream[idx] if idx < len(bit_stream) else 0
                    mat[r][c] = bool(bit)
                    idx += 1
        upward = not upward
        col -= 2


def _mask_fn(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _write_format_info(mat, size: int, mask_id: int):
    fmt = _bch_format_bits(0b00, mask_id)  # ECC Level M = 00
    # Copy 1: top-left around finder
    coords1_r = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8]
    coords1_c = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0]
    for i in range(15):
        bit = bool((fmt >> i) & 1)
        mat[coords1_r[i]][coords1_c[i]] = bit

    # Copy 2: bottom-left (bits 14..8) and top-right (bits 7..0)
    for k in range(7):
        mat[size - 1 - k][8] = bool((fmt >> (14 - k)) & 1)
    for k in range(8):
        mat[8][size - 8 + k] = bool((fmt >> (7 - k)) & 1)


def _penalty_score(mat, size: int) -> int:
    score = 0
    # Rule 1: 5+ consecutive same-color modules in rows/cols
    for r in range(size):
        run_color = mat[r][0]
        run_len = 1
        for c in range(1, size):
            if mat[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color = mat[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    for c in range(size):
        run_color = mat[0][c]
        run_len = 1
        for r in range(1, size):
            if mat[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color = mat[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = mat[r][c]
            if mat[r][c + 1] == v and mat[r + 1][c] == v and mat[r + 1][c + 1] == v:
                score += 3

    # Rule 3: 1:1:3:1:1 finder-like patterns
    pat1 = [True, False, True, True, True, False, True, False, False, False, False]
    pat2 = [False, False, False, False, True, False, True, True, True, False, True]
    for r in range(size):
        row = mat[r]
        for c in range(size - 10):
            seg = row[c:c + 11]
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(size):
        col_vals = [mat[r][c] for r in range(size)]
        for r in range(size - 10):
            seg = col_vals[r:r + 11]
            if seg == pat1 or seg == pat2:
                score += 40

    # Rule 4: dark ratio balance
    dark = sum(1 for r in range(size) for c in range(size) if mat[r][c])
    pct = (dark * 100) / (size * size)
    prev5 = int(pct // 5) * 5
    next5 = prev5 + 5
    score += min(abs(prev5 - 50) // 5, abs(next5 - 50) // 5) * 10
    return score


def qr_matrix(text: str) -> list[list[bool]]:
    payload = text.encode("utf-8")
    ver, size, total_data, num_blocks, data_per_blk, ec_per_blk, align = _pick_version(len(payload))
    data_cw = _encode_data_bits(payload, total_data)

    # Split into blocks and compute Reed-Solomon EC
    data_blocks = [data_cw[i * data_per_blk:(i + 1) * data_per_blk] for i in range(num_blocks)]
    ec_blocks = [_rs_remainder(blk, ec_per_blk) for blk in data_blocks]

    # Interleave data then EC codewords
    stream_bytes = []
    for i in range(data_per_blk):
        for blk in data_blocks:
            stream_bytes.append(blk[i])
    for i in range(ec_per_blk):
        for blk in ec_blocks:
            stream_bytes.append(blk[i])

    bit_stream = []
    for byte in stream_bytes:
        for shift in range(7, -1, -1):
            bit_stream.append((byte >> shift) & 1)

    base_mat, is_func = _build_base_matrix(ver, size, align)
    _apply_data(base_mat, is_func, size, bit_stream)

    best_mat = None
    best_score = 10**9
    for mask_id in range(8):
        cand = [
            [
                (base_mat[r][c] ^ _mask_fn(mask_id, r, c)) if not is_func[r][c] else base_mat[r][c]
                for c in range(size)
            ]
            for r in range(size)
        ]
        _write_format_info(cand, size, mask_id)
        sc = _penalty_score(cand, size)
        if sc < best_score:
            best_score = sc
            best_mat = cand
    return best_mat


def qr_svg(text: str, module_px: int = 10, border: int = 4, fg: str = "#060b13", bg: str = "#ffffff") -> str:
    mat = qr_matrix(text)
    n = len(mat)
    dim = (n + 2 * border) * module_px
    rects = []
    for r, row in enumerate(mat):
        for c, val in enumerate(row):
            if val:
                x = (c + border) * module_px
                y = (r + border) * module_px
                rects.append(f'<rect x="{x}" y="{y}" width="{module_px}" height="{module_px}"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        f'<rect width="{dim}" height="{dim}" fill="{bg}"/>'
        f'<g fill="{fg}">{"".join(rects)}</g>'
        f'</svg>'
    )


def _pure_png(width: int, height: int, rgb_rows: list[bytes]) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)

    raw = b"".join(b"\x00" + row for row in rgb_rows)
    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, level=6))
        + chunk(b"IEND", b"")
    )


def qr_png_bytes(text: str, module_px: int = 14, border: int = 4, card: bool = False, subtitle: str = "") -> bytes:
    mat = qr_matrix(text)
    n = len(mat)
    qr_dim = (n + 2 * border) * module_px

    try:
        from PIL import Image, ImageDraw, ImageFont

        if not card:
            img = Image.new("RGB", (qr_dim, qr_dim), (255, 255, 255))
            draw = ImageDraw.Draw(img)
            for r, row in enumerate(mat):
                for c, val in enumerate(row):
                    if val:
                        x0 = (c + border) * module_px
                        y0 = (r + border) * module_px
                        draw.rectangle([x0, y0, x0 + module_px - 1, y0 + module_px - 1], fill=(6, 11, 19))
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return buf.getvalue()

        # Branded printable card
        pad_x = 48
        header_h = 84
        footer_h = 82
        w = qr_dim + pad_x * 2
        h = header_h + qr_dim + footer_h
        img = Image.new("RGB", (w, h), (6, 11, 19))
        draw = ImageDraw.Draw(img)

        # Subtle cyan border frame
        draw.rounded_rectangle([8, 8, w - 9, h - 9], radius=24, outline=(0, 210, 225), width=2)

        try:
            font_title = ImageFont.truetype("arialbd.ttf", 26)
            font_sub = ImageFont.truetype("arial.ttf", 15)
            font_url = ImageFont.truetype("consola.ttf", 16)
        except Exception:
            font_title = ImageFont.load_default()
            font_sub = ImageFont.load_default()
            font_url = ImageFont.load_default()

        title_txt = "NEURO-STABILIZER"
        sub_txt = "Scan to open monitoring platform"
        url_txt = subtitle or text

        tb = draw.textbbox((0, 0), title_txt, font=font_title)
        draw.text(((w - (tb[2] - tb[0])) // 2, 24), title_txt, fill=(0, 242, 254), font=font_title)
        sb = draw.textbbox((0, 0), sub_txt, font=font_sub)
        draw.text(((w - (sb[2] - sb[0])) // 2, 56), sub_txt, fill=(148, 163, 184), font=font_sub)

        # White rounded card behind QR so camera contrast is 100% reliable
        draw.rounded_rectangle([pad_x - 10, header_h - 4, pad_x + qr_dim + 10, header_h + qr_dim + 10], radius=16, fill=(255, 255, 255))
        for r, row in enumerate(mat):
            for c, val in enumerate(row):
                if val:
                    x0 = pad_x + (c + border) * module_px
                    y0 = header_h + (r + border) * module_px
                    draw.rectangle([x0, y0, x0 + module_px - 1, y0 + module_px - 1], fill=(6, 11, 19))

        ub = draw.textbbox((0, 0), url_txt, font=font_url)
        draw.text(((w - (ub[2] - ub[0])) // 2, header_h + qr_dim + 28), url_txt, fill=(248, 250, 252), font=font_url)

        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()
    except ImportError:
        # Pure-Python PNG fallback
        fg_rgb = b"\x06\x0b\x13"
        bg_rgb = b"\xff\xff\xff"
        rows = []
        blank_row = bg_rgb * qr_dim
        for _ in range(border * module_px):
            rows.append(blank_row)
        for row in mat:
            line = [bg_rgb * (border * module_px)]
            for val in row:
                line.append((fg_rgb if val else bg_rgb) * module_px)
            line.append(bg_rgb * (border * module_px))
            row_bytes = b"".join(line)
            for _ in range(module_px):
                rows.append(row_bytes)
        for _ in range(border * module_px):
            rows.append(blank_row)
        return _pure_png(qr_dim, qr_dim, rows)


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080/"
    out_png = sys.argv[2] if len(sys.argv) > 2 else "neuro-stabilizer-qr.png"
    with open(out_png, "wb") as f:
        f.write(qr_png_bytes(target, card=True, subtitle=target))
    print(f"Generated QR code for {target} -> {out_png}")
