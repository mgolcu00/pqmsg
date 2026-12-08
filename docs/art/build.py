"""Draws the diagrams in docs/media: a light and a dark SVG for each.

Text is turned into outlines (Anybody, OFL) so the images look the same on
GitHub, in any browser and offline.

    pip install fonttools brotli uharfbuzz
    python docs/art/build.py
"""

import io
from pathlib import Path

import uharfbuzz as hb
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "media"

_woff = TTFont(ROOT / "assets" / "fonts" / "Anybody.woff2")
_woff.flavor = None
_buf = io.BytesIO()
_woff.save(_buf)
FACE = hb.Face(hb.Blob(_buf.getvalue()))
UPEM = FACE.upem

THEMES = {
    "light": dict(
        bg="none", ink="#17202B", muted="#5D6878", rule="#C3CBD7", line="#8A96A8",
        pq="#2B54D9", pq_ink="#FFFFFF", pq_soft="#E3E9FC", box="#FFFFFF", faint="#F1F4F8",
    ),
    "dark": dict(
        bg="none", ink="#E7ECF3", muted="#8C97A8", rule="#3A4555", line="#6F7C90",
        pq="#6F8CFF", pq_ink="#0E1521", pq_soft="#1E2A4D", box="#161D28", faint="#121821",
    ),
}

W = 880


def num(v):
    return f"{v:.1f}".rstrip("0").rstrip(".")


def text(s, x, y, size, color, wght=400, wdth=100, anchor="start", track=0):
    """Text as an outline path. Returns (svg, width); y is the baseline."""
    font = hb.Font(FACE)
    font.set_variations({"wght": wght, "wdth": wdth})
    buf = hb.Buffer()
    buf.add_str(s)
    buf.guess_segment_properties()
    hb.shape(font, buf, {"kern": True, "liga": True})
    scale = size / UPEM
    adv = sum(p.x_advance for p in buf.glyph_positions) * scale + track * (len(s) - 1)
    if anchor == "end":
        x -= adv
    elif anchor == "middle":
        x -= adv / 2
    pen_x = 0.0
    paths = []
    for info, pos in zip(buf.glyph_infos, buf.glyph_positions):
        if s[info.cluster] == "+":
            # Anybody's plus is tiny at small sizes; draw a clear one.
            cx = x + pen_x + pos.x_advance * scale / 2
            cy = y - size * 0.34
            arm, th = size * 0.27, max(1.2, size * 0.07 * (wght / 450) ** 0.5)
            paths.append(f"M{num(cx - arm)} {num(cy - th / 2)}h{num(2 * arm)}v{num(th)}h{num(-2 * arm)}Z"
                         f"M{num(cx - th / 2)} {num(cy - arm)}h{num(th)}v{num(2 * arm)}h{num(-th)}Z")
            pen_x += pos.x_advance * scale + track
            continue
        sp = SVGPathPen(None, ntos=num)
        tp = TransformPen(sp, (scale, 0, 0, -scale, x + pen_x + pos.x_offset * scale, y - pos.y_offset * scale))
        font.draw_glyph_with_pen(info.codepoint, tp)
        d = sp.getCommands()
        if d:
            paths.append(d)
        pen_x += pos.x_advance * scale + track
    return (f'<path fill="{color}" d="{" ".join(paths)}"/>' if paths else ""), adv


def t(*a, **k):
    return text(*a, **k)[0]


def rect(x, y, w, h, fill, stroke="none", r=10, sw=1.2, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<rect x="{num(x)}" y="{num(y)}" width="{num(w)}" height="{num(h)}" rx="{r}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def line(x1, y1, x2, y2, color, sw=1.6, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (f'<line x1="{num(x1)}" y1="{num(y1)}" x2="{num(x2)}" y2="{num(y2)}" stroke="{color}" '
            f'stroke-width="{sw}" stroke-linecap="round"{d}/>')


def arrow(x1, y1, x2, y2, color, sw=1.8, head=8, dash=None):
    """A straight arrow with a filled head at (x2, y2)."""
    import math
    ang = math.atan2(y2 - y1, x2 - x1)
    bx, by = x2 - head * math.cos(ang), y2 - head * math.sin(ang)
    px, py = -math.sin(ang) * head * 0.5, math.cos(ang) * head * 0.5
    tri = f'<path fill="{color}" d="M{num(x2)} {num(y2)}L{num(bx + px)} {num(by + py)}L{num(bx - px)} {num(by - py)}Z"/>'
    return line(x1, y1, bx, by, color, sw, dash) + tri


def svg(height, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height}" width="{W}" height="{height}" '
            f'role="img"><title>{title}</title>{body}</svg>')


def write(name, height, build, title):
    for theme, c in THEMES.items():
        (OUT / f"{name}-{theme}.svg").write_text(svg(height, build(c), title))


ICON = (
    '<path fill="{bubble}" d="M18 4h28a14 14 0 0 1 14 14v18a14 14 0 0 1-14 14H27l-13.5 10.2c-1 .8-2.5 0-2.3-1.3'
    'L12.6 49A14 14 0 0 1 4 36V18A14 14 0 0 1 18 4z"/>'
    '<g fill="{dot}" fill-opacity=".5"><circle cx="14.5" cy="12.5" r="2.6"/><circle cx="27.5" cy="14.5" r="2.6"/>'
    '<circle cx="40.5" cy="16.5" r="2.6"/><circle cx="18.5" cy="23.5" r="2.6"/><circle cx="44.5" cy="27.5" r="2.6"/>'
    '<circle cx="22.5" cy="34.5" r="2.6"/><circle cx="48.5" cy="38.5" r="2.6"/></g>'
    '<path d="M31.5 25.5 35.5 36.5" stroke="{dot}" stroke-width="3.6" stroke-linecap="round"/>'
    '<circle cx="31.5" cy="25.5" r="3.6" fill="{dot}"/><circle cx="35.5" cy="36.5" r="3.6" fill="{dot}"/>'
)


def icon(x, y, size, c):
    s = size / 64
    return f'<g transform="translate({num(x)} {num(y)}) scale({num(s)})">' + ICON.format(bubble=c["pq"], dot="#FFFFFF") + "</g>"


# ---------------------------------------------------------------- hero

def hero(c):
    out = [lattice(c)]
    out.append(icon(0, 6, 92, c))
    out.append(t("pqmsg", 112, 80, 84, c["ink"], wght=820, wdth=140, track=-1))
    out.append(t("Post-quantum messaging you run yourself.", 4, 150, 27, c["ink"], wght=430, wdth=98))
    out.append(t("Pure Rust, one small binary, its own database. Three kinds of math in every session.", 4, 184,
                 17, c["muted"], wght=420, wdth=100))
    # Four facts, the same numbers as in the README.
    facts = [("3", "kinds of math in every session"),
             ("1.2 MB", "server, one static binary"),
             ("5 MB", "Docker image, demo included"),
             ("10,000/s", "messages end to end, fsync on")]
    y = 214
    out.append(line(4, y, W, y, c["rule"], sw=1))
    col = (W - 4) / 4
    for i, (big, small) in enumerate(facts):
        x = 4 + i * col + (0 if i == 0 else 18)
        if i:
            out.append(line(4 + i * col, y + 14, 4 + i * col, y + 70, c["rule"], sw=1))
        out.append(t(big, x, y + 44, 28, c["ink"], wght=740, wdth=118))
        out.append(t(small, x, y + 66, 13, c["muted"], wght=430, wdth=96))
    return "".join(out)


def lattice(c):
    """A skewed lattice at the top right of the hero, with one short basis:
    the problem ML-KEM's security rests on, as in the icon."""
    out = []
    b1, b2 = (30, 5), (9, 20)
    ox, oy = 736, 46
    x0, x1, y1 = 640, W - 6, 164
    for i in range(-12, 12):
        for j in range(-8, 8):
            x = ox + i * b1[0] + j * b2[0]
            y = oy + i * b1[1] + j * b2[1]
            if x0 <= x <= x1 and 6 <= y <= y1:
                fade = min(1, (x - x0) / 90) * min(1, (y1 - y) / 50 + 0.2)
                out.append(f'<circle cx="{num(x)}" cy="{num(y)}" r="2.1" fill="{c["line"]}" fill-opacity="{num(0.6 * fade)}"/>')
    # A long, nearly parallel basis of the same lattice (2*2 - 1*3 = 1): what an attacker is given.
    for a, b in ((2, 1), (3, 2)):
        x, y = ox + a * b1[0] + b * b2[0], oy + a * b1[1] + b * b2[1]
        out.append(line(ox, oy, x, y, c["line"], sw=1.4))
        out.append(f'<circle cx="{num(x)}" cy="{num(y)}" r="3.2" fill="{c["line"]}"/>')
    # The short basis: the secret.
    for x, y in ((ox + b1[0], oy + b1[1]), (ox + b2[0], oy + b2[1])):
        out.append(line(ox, oy, x, y, c["pq"], sw=3.2))
        out.append(f'<circle cx="{num(x)}" cy="{num(y)}" r="4.2" fill="{c["pq"]}"/>')
    out.append(f'<circle cx="{ox}" cy="{oy}" r="4.8" fill="{c["ink"]}"/>')
    return "".join(out)


# ---------------------------------------------------------------- the three families

# One look per family, the same in every diagram: elliptic curves are plain,
# lattices solid, codes tinted.
def fam(c, kind):
    """(fill, stroke, ink, muted) for a box of one family."""
    if kind == "lattice":
        return c["pq"], "none", c["pq_ink"], c["pq_ink"]
    if kind == "code":
        return c["pq_soft"], c["pq"], c["ink"], c["muted"]
    return c["box"], c["rule"], c["ink"], c["muted"]


def curve_motif(c, x0, y0, w, h):
    """y^2 = x^3 - x + 1, with a chord through two points: elliptic curve addition."""
    import math
    xr = -1.3247  # the real root of x^3 - x + 1
    pts = []
    n = 60
    for i in range(n + 1):
        x = xr + (1.9 - xr) * (i / n) ** 1.6
        y = math.sqrt(max(0.0, x ** 3 - x + 1))
        pts.append((x, y))
    sx, sy = w / (1.9 - xr), h / 2 / 2.6
    def P(x, y):
        return (x0 + (x - xr) * sx, y0 + h / 2 - y * sy)
    up = [P(x, y) for x, y in pts]
    down = [P(x, -y) for x, y in reversed(pts)]
    d = "M" + " L".join(f"{num(a)} {num(b)}" for a, b in down + up)
    out = [f'<path d="{d}" fill="none" stroke="{c["ink"]}" stroke-width="2"/>']
    p1, p2 = P(-1.0, 1.0), P(0.0, 1.0)
    p3 = P(1.0, 1.0)
    out.append(line(p1[0] - 14, p1[1], p3[0] + 14, p3[1], c["line"], sw=1.3))
    for q in (p1, p2, p3):
        out.append(f'<circle cx="{num(q[0])}" cy="{num(q[1])}" r="3.6" fill="{c["pq"]}"/>')
    return "".join(out)


def lattice_motif(c, x0, y0, w, h):
    out = []
    b1, b2 = (26, 4), (8, 17)
    ox, oy = x0 + w / 2 - 10, y0 + h / 2
    for i in range(-8, 9):
        for j in range(-6, 7):
            x, y = ox + i * b1[0] + j * b2[0], oy + i * b1[1] + j * b2[1]
            if x0 <= x <= x0 + w and y0 <= y <= y0 + h:
                out.append(f'<circle cx="{num(x)}" cy="{num(y)}" r="2.1" fill="{c["line"]}"/>')
    for x, y in ((ox + b1[0], oy + b1[1]), (ox + b2[0], oy + b2[1])):
        out.append(line(ox, oy, x, y, c["pq"], sw=3))
        out.append(f'<circle cx="{num(x)}" cy="{num(y)}" r="3.6" fill="{c["pq"]}"/>')
    out.append(f'<circle cx="{num(ox)}" cy="{num(oy)}" r="4" fill="{c["ink"]}"/>')
    return "".join(out)


def code_motif(c, x0, y0, w, h):
    """A codeword as a row of bits, with a few flipped: the errors one must find to decode."""
    out = []
    cols, rows, s, g = 12, 4, 13, 5
    gw = cols * s + (cols - 1) * g
    ox = x0 + (w - gw) / 2
    oy = y0 + (h - (rows * s + (rows - 1) * g)) / 2
    bits = [0b101101001011, 0b011010110100, 0b110001011101, 0b001110100110]
    errors = {(0, 4), (2, 9), (3, 1)}
    for r in range(rows):
        for k in range(cols):
            x, y = ox + k * (s + g), oy + r * (s + g)
            if (r, k) in errors:
                out.append(rect(x, y, s, s, c["pq"], "none", r=2))
            elif bits[r] >> (cols - 1 - k) & 1:
                out.append(rect(x, y, s, s, c["ink"], "none", r=2))
            else:
                out.append(rect(x + .75, y + .75, s - 1.5, s - 1.5, "none", c["line"], r=2, sw=1.2))
    return "".join(out)


def families(c):
    out = []
    cards = [
        ("curve", "Elliptic curves", "P-384", "discrete logarithms", curve_motif),
        ("lattice", "Lattices", "ML-KEM-1024", "Module-LWE", lattice_motif),
        ("code", "Codes", "HQC-256", "decoding random codes", code_motif),
    ]
    cw, gap, ch = 280, 20, 182
    for i, (kind, name, algo, problem, motif) in enumerate(cards):
        x = i * (cw + gap)
        out.append(rect(x, 0, cw, ch, c["box"], c["rule"], r=14))
        out.append(motif(c, x + 24, 16, cw - 48, 70))
        out.append(t(name, x + 20, 118, 20, c["ink"], wght=740, wdth=116))
        out.append(t(algo, x + 20, 143, 15.5, c["ink"], wght=560))
        out.append(t(problem, x + 20, 164, 13, c["muted"], wght=430))
        out.append(line(x + cw / 2, ch + 2, 440, 236, c["pq"] if kind != "curve" else c["line"], sw=1.8))
    out.append(rect(330, 228, 220, 56, c["pq_soft"], c["pq"], r=12, sw=1.8))
    out.append(t("session key", 440, 254, 18, c["ink"], wght=760, wdth=114, anchor="middle"))
    out.append(t("HKDF over all three", 440, 273, 12.5, c["muted"], wght=450, anchor="middle"))
    out.append(t("Break one, or two, and the session stays sealed. An attacker has to break all three.", 440, 316,
                 15, c["ink"], wght=520, anchor="middle"))
    return "".join(out)


# ---------------------------------------------------------------- architecture

def architecture(c):
    out = []
    y0 = 150
    bw, bh = 226, 104
    xs = [0, 327, 654]
    names = [("Alice", "pqmsg client", "Rust, or wasm in the browser"),
             ("pqmsgd", "store and forward", "its own log-structured DB"),
             ("Bob", "pqmsg client", "Rust, or wasm in the browser")]
    # End-to-end arc over everything.
    out.append(f'<path d="M113 {y0 - 6} C 113 34, 767 34, 767 {y0 - 6}" fill="none" stroke="{c["pq"]}" '
               f'stroke-width="2.4" stroke-dasharray="7 6"/>')
    for x in (113, 767):
        out.append(f'<circle cx="{x}" cy="{y0 - 6}" r="4.5" fill="{c["pq"]}"/>')
    out.append(rect(232, 28, 416, 52, c["box"], c["pq"], r=10, sw=1.6))
    out.append(t("End to end: PQXDH with all three kinds of math,", 440, 50, 15.5, c["ink"], wght=620, anchor="middle"))
    out.append(t("then a ratchet with P-384 + ML-KEM every turn", 440, 70, 15.5, c["ink"], wght=620, anchor="middle"))

    for i, (x, (name, role, note)) in enumerate(zip(xs, names)):
        server = i == 1
        out.append(rect(x, y0, bw, bh, c["faint"] if server else c["box"], c["rule"], r=14))
        out.append(t(name, x + 18, y0 + 38, 24, c["ink"], wght=760, wdth=118))
        out.append(t(role, x + 18, y0 + 64, 15, c["ink"], wght=470))
        out.append(t(note, x + 18, y0 + 86, 13, c["muted"], wght=420, wdth=96))

    # The two links.
    for x1, x2 in ((bw, 327), (327 + bw, 654)):
        mid = (x1 + x2) / 2
        out.append(rect(x1 + 6, y0 + 28, x2 - x1 - 12, 48, c["pq_soft"], "none", r=24))
        out.append(arrow(x1 + 14, y0 + 52, x2 - 12, y0 + 52, c["pq"], sw=2.2))
        out.append(arrow(x2 - 14, y0 + 52, x1 + 12, y0 + 52, c["pq"], sw=2.2))
        out.append(t("WebSocket", mid, y0 + 46, 11.5, c["ink"], wght=560, wdth=92, anchor="middle"))

    yb = y0 + bh + 34
    out.append(t("Link: P-384 + ML-KEM-1024 + HQC-256 handshake, ChaCha20-Poly1305 frames.", 0, yb, 14.5, c["muted"],
                 wght=430))
    out.append(t("The server learns who talks to whom and when, never what they say.", 0, yb + 24, 14.5,
                 c["muted"], wght=430))
    return "".join(out)


# ---------------------------------------------------------------- transport handshake

def transport(c):
    out = []
    xc, xs = 120, 560
    top, step = 66, 70
    for x, name, sub in ((xc, "client", "ephemeral e, e_kem"), (xs, "server", "static S, S_kem, S_hqc")):
        out.append(t(name, x, 26, 21, c["ink"], wght=760, wdth=118, anchor="middle"))
        out.append(t(sub, x, 46, 13, c["muted"], wght=430, anchor="middle"))
        out.append(line(x, 58, x, top + step * 4 - 18, c["rule"], sw=1.4))

    msgs = [
        (False, "ServerHello", "S, S_kem, S_hqc", "client checks the pinned fingerprint", None),
        (True, "ClientHello", "e, e_kem, Encaps(S_kem), Encaps(S_hqc)", "mix DH(e, S), ML-KEM #1, HQC", "pq"),
        (False, "ServerReply", "e', Encaps(e_kem), confirm tag", "mix DH(e', e) and ML-KEM #2", "pq"),
        (True, "ClientAuth", "Enc(identity, ECDSA P-384 + ML-DSA-87 signature)", "server checks the signature", "sig"),
    ]
    for i, (to_server, name, carries, effect, kind) in enumerate(msgs):
        y = top + step * i + 12
        x1, x2 = (xc, xs) if to_server else (xs, xc)
        color = c["pq"] if kind else c["line"]
        out.append(arrow(x1 + (6 if to_server else -6), y, x2 + (-6 if to_server else 6), y, color, sw=2.2))
        out.append(t(name, (xc + xs) / 2, y - 10, 15.5, c["ink"], wght=650, anchor="middle"))
        out.append(t(carries, (xc + xs) / 2, y + 22, 13, c["muted"], wght=440, anchor="middle"))
        if kind == "pq":
            out.append(rect(620, y - 17, 260, 30, c["pq"], "none", r=8))
            out.append(t(effect, 750, y + 3, 12.5, c["pq_ink"], wght=600, anchor="middle"))
        else:
            out.append(t(effect, 750, y + 3, 12.5, c["muted"], wght=470, anchor="middle"))

    yb = top + step * 4 + 14
    out.append(rect(0, yb, W, 50, c["faint"], c["rule"], r=10))
    out.append(t("Session keys come from HKDF over the chaining key: two P-384, two ML-KEM-1024 and one HQC-256",
                 18, yb + 22, 14, c["ink"], wght=520))
    out.append(t("secret. A recording of the handshake stays sealed unless all three kinds of math are broken.", 18,
                 yb + 40, 14, c["ink"], wght=520))
    return "".join(out)


# ---------------------------------------------------------------- PQXDH

def pqxdh(c):
    out = []
    rows = [
        ("DH1", "P-384( IK_A , SPK_B )", "identity x signed prekey", "curve"),
        ("DH2", "P-384( EK_A , IK_B )", "ephemeral x identity", "curve"),
        ("DH3", "P-384( EK_A , SPK_B )", "ephemeral x signed prekey", "curve"),
        ("DH4", "P-384( EK_A , OPK_B )", "ephemeral x one-time prekey", "curve"),
        ("SS1", "ML-KEM-1024.Encaps( PQPK_B )", "lattice, one-time", "lattice"),
        ("SS2", "HQC-256.Encaps( HQCPK_B )", "codes, signed", "code"),
    ]
    y = 8
    mid = 8 + len(rows) * 50 / 2 - 5
    for name, op, why, kind in rows:
        fill, stroke, ink, sub = fam(c, kind)
        out.append(rect(0, y, 520, 40, fill, stroke, r=9, sw=1.4 if kind == "code" else 1.2))
        out.append(t(name, 16, y + 26, 16, ink, wght=760, wdth=112))
        out.append(t(op, 74, y + 26, 15, ink, wght=560))
        out.append(t(why, 506, y + 26, 12.5, sub, wght=440, anchor="end"))
        out.append(arrow(526, y + 20, 592, mid, c["line"] if kind == "curve" else c["pq"], sw=1.6, head=7))
        y += 50
    out.append(rect(598, mid - 32, 120, 64, c["box"], c["ink"], r=12, sw=1.6))
    out.append(t("HKDF", 658, mid - 2, 19, c["ink"], wght=760, wdth=118, anchor="middle"))
    out.append(t("SHA-256", 658, mid + 19, 12.5, c["muted"], wght=470, anchor="middle"))
    out.append(arrow(722, mid, 780, mid, c["ink"], sw=2))
    out.append(rect(786, mid - 24, 94, 48, c["pq_soft"], c["pq"], r=12, sw=1.6))
    out.append(t("SK", 833, mid + 7, 22, c["ink"], wght=800, wdth=120, anchor="middle"))

    yt = y + 34
    out.append(t("Alice fetches Bob's bundle, verifies every signature (ECDSA P-384 + ML-DSA-87) and derives SK", 0, yt,
                 14.5, c["muted"], wght=430))
    out.append(t("alone; Bob derives the same SK from her first message. SK stays secret while any one of the", 0,
                 yt + 22, 14.5, c["muted"], wght=430))
    out.append(t("three holds: curves (DH1 to DH4), lattices (SS1) or codes (SS2).", 0, yt + 44, 14.5, c["muted"],
                 wght=430))
    return "".join(out)


# ---------------------------------------------------------------- ratchet

def ratchet(c):
    out = []
    ys = 54  # root chain line
    xs = [40, 250, 460, 670]
    out.append(t("root key, seeded by PQXDH: P-384 + ML-KEM + HQC", 0, 22, 13, c["muted"], wght=520))
    for i, x in enumerate(xs):
        out.append(f'<circle cx="{x}" cy="{ys}" r="17" fill="{c["box"]}" stroke="{c["ink"]}" stroke-width="1.6"/>')
        out.append(t(f"RK{i}", x, ys + 4.5, 12, c["ink"], wght=700, wdth=90, anchor="middle"))
        if i + 1 < len(xs):
            out.append(arrow(x + 19, ys, xs[i + 1] - 20, ys, c["ink"], sw=1.8))
    turns = [("Alice sends", "P-384"), ("Bob replies", "P-384 + ML-KEM"), ("Alice replies", "P-384 + ML-KEM")]
    for i, (who, mix) in enumerate(turns):
        x = (xs[i] + xs[i + 1]) / 2
        pq = "ML-KEM" in mix
        out.append(rect(x - 82, 84, 164, 46, c["pq"] if pq else c["box"], "none" if pq else c["rule"], r=10))
        out.append(t(mix, x, 104, 13.5, c["pq_ink"] if pq else c["ink"], wght=650, anchor="middle"))
        out.append(t("into the root KDF", x, 121, 11.5, c["pq_ink"] if pq else c["muted"], wght=450, anchor="middle"))
        out.append(arrow(x, 84, x, ys + 6, c["pq"] if pq else c["line"], sw=1.6, head=7))
        # sending chain with message keys
        out.append(t(who, x, 160, 14.5, c["ink"], wght=650, anchor="middle"))
        for k in range(3):
            kx = x - 56 + k * 56
            out.append(rect(kx - 22, 176, 44, 30, c["faint"], c["rule"], r=8))
            out.append(t(f"mk{k}", kx, 196, 12, c["ink"], wght=560, anchor="middle"))
            if k < 2:
                out.append(arrow(kx + 23, 191, kx + 33, 191, c["line"], sw=1.4, head=5))
    out.append(t("Each message key is used once and deleted: old messages stay closed (forward secrecy).", 0, 248,
                 14.5, c["muted"], wght=430))
    out.append(t("Each reply mixes fresh P-384 and ML-KEM secrets into the root: after a compromise, the next turn",
                 0, 270, 14.5, c["muted"], wght=430))
    out.append(t("locks the attacker out again. The HQC secret from PQXDH stays at the root of the whole chain.", 0,
                 292, 14.5, c["muted"], wght=430))
    return "".join(out)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    write("hero", 290, hero, "pqmsg: post-quantum messaging you run yourself")
    write("families", 330, families, "Every pqmsg session mixes elliptic curves (P-384), lattices (ML-KEM-1024) and codes (HQC-256) into one key")
    write("architecture", 330, architecture, "pqmsg architecture")
    write("transport", 412, transport, "The pqmsg transport handshake")
    write("pqxdh", 412, pqxdh, "PQXDH key agreement")
    write("ratchet", 300, ratchet, "The P-384 and ML-KEM Double Ratchet")
    print("wrote", sorted(p.name for p in OUT.glob("*.svg")))
