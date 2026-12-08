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
    out.append(t("Pure Rust, one small binary, its own database. ML-KEM-768 in every key exchange.", 4, 184, 17,
                 c["muted"], wght=420, wdth=100))
    # Four measured facts, the same numbers as in the README.
    facts = [("1.1 MB", "server, one static binary"),
             ("4.5 MB", "Docker image, demo included"),
             ("12,000/s", "messages end to end, fsync on"),
             ("0", "C dependencies: no OpenSSL")]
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
    out.append(t("End to end: PQXDH, then a Double Ratchet", 440, 50, 15.5, c["ink"], wght=620, anchor="middle"))
    out.append(t("with an ML-KEM-768 step every turn", 440, 70, 15.5, c["ink"], wght=620, anchor="middle"))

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
    out.append(t("Link: X25519 + ML-KEM-768 handshake, ChaCha20-Poly1305 frames.", 0, yb, 14.5, c["muted"], wght=430))
    out.append(t("The server learns who talks to whom and when, never what they say.", 0, yb + 24, 14.5,
                 c["muted"], wght=430))
    return "".join(out)


# ---------------------------------------------------------------- transport handshake

def transport(c):
    out = []
    xc, xs = 120, 560
    top, step = 66, 70
    for x, name, sub in ((xc, "client", "ephemeral e, e_kem"), (xs, "server", "static S, S_kem")):
        out.append(t(name, x, 26, 21, c["ink"], wght=760, wdth=118, anchor="middle"))
        out.append(t(sub, x, 46, 13, c["muted"], wght=430, anchor="middle"))
        out.append(line(x, 58, x, top + step * 4 - 18, c["rule"], sw=1.4))

    msgs = [
        (False, "ServerHello", "S, S_kem", "client checks the pinned fingerprint", None),
        (True, "ClientHello", "e, e_kem, Encaps(S_kem)", "mix DH(e, S) and ML-KEM secret #1", "pq"),
        (False, "ServerReply", "e', Encaps(e_kem), confirm tag", "mix DH(e', e) and ML-KEM secret #2", "pq"),
        (True, "ClientAuth", "Enc(identity, Ed25519+ML-DSA-65 signature)", "server checks the signature", "sig"),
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
    out.append(t("Session keys come from HKDF over the chaining key, so they depend on two X25519 and two ML-KEM-768",
                 18, yb + 22, 14, c["ink"], wght=520))
    out.append(t("secrets: a recording of the handshake stays sealed even if X25519 is broken later.", 18, yb + 40, 14,
                 c["ink"], wght=520))
    return "".join(out)


# ---------------------------------------------------------------- PQXDH

def pqxdh(c):
    out = []
    rows = [
        ("DH1", "X25519( IK_A , SPK_B )", "identity x signed prekey", False),
        ("DH2", "X25519( EK_A , IK_B )", "ephemeral x identity", False),
        ("DH3", "X25519( EK_A , SPK_B )", "ephemeral x signed prekey", False),
        ("DH4", "X25519( EK_A , OPK_B )", "ephemeral x one-time prekey", False),
        ("SS", "ML-KEM-768.Encaps( PQPK_B )", "signed, one-time", True),
    ]
    y = 8
    for name, op, why, pq in rows:
        out.append(rect(0, y, 520, 40, c["pq"] if pq else c["box"], "none" if pq else c["rule"], r=9))
        ink = c["pq_ink"] if pq else c["ink"]
        sub = c["pq_ink"] if pq else c["muted"]
        out.append(t(name, 16, y + 26, 16, ink, wght=760, wdth=112))
        out.append(t(op, 74, y + 26, 15, ink, wght=560))
        out.append(t(why, 506, y + 26, 12.5, sub, wght=440, anchor="end"))
        out.append(arrow(526, y + 20, 592, 140, c["pq"] if pq else c["line"], sw=1.6, head=7))
        y += 50
    out.append(rect(598, 108, 120, 64, c["box"], c["ink"], r=12, sw=1.6))
    out.append(t("HKDF", 658, 138, 19, c["ink"], wght=760, wdth=118, anchor="middle"))
    out.append(t("SHA-256", 658, 159, 12.5, c["muted"], wght=470, anchor="middle"))
    out.append(arrow(722, 140, 780, 140, c["ink"], sw=2))
    out.append(rect(786, 116, 94, 48, c["pq_soft"], c["pq"], r=12, sw=1.6))
    out.append(t("SK", 833, 147, 22, c["ink"], wght=800, wdth=120, anchor="middle"))

    out.append(t("Alice fetches Bob's bundle, verifies every signature (Ed25519 + ML-DSA-65), and derives SK", 0, 290,
                 14.5, c["muted"], wght=430))
    out.append(t("alone; Bob derives the same SK from her first message. Breaking X25519 later reveals", 0, 312,
                 14.5, c["muted"], wght=430))
    out.append(t("DH1 to DH4, but not SS.", 0, 334, 14.5, c["muted"], wght=430))
    return "".join(out)


# ---------------------------------------------------------------- ratchet

def ratchet(c):
    out = []
    ys = 54  # root chain line
    xs = [40, 250, 460, 670]
    out.append(t("root key", 0, 22, 13, c["muted"], wght=520))
    for i, x in enumerate(xs):
        out.append(f'<circle cx="{x}" cy="{ys}" r="17" fill="{c["box"]}" stroke="{c["ink"]}" stroke-width="1.6"/>')
        out.append(t(f"RK{i}", x, ys + 4.5, 12, c["ink"], wght=700, wdth=90, anchor="middle"))
        if i + 1 < len(xs):
            out.append(arrow(x + 19, ys, xs[i + 1] - 20, ys, c["ink"], sw=1.8))
    turns = [("Alice sends", "X25519"), ("Bob replies", "X25519 + ML-KEM"), ("Alice replies", "X25519 + ML-KEM")]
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
    out.append(t("Each reply mixes fresh X25519 and ML-KEM secrets into the root: after a compromise, the next turn",
                 0, 270, 14.5, c["muted"], wght=430))
    out.append(t("locks the attacker out again, even one with a quantum computer.", 0, 292, 14.5, c["muted"], wght=430))
    return "".join(out)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    write("hero", 290, hero, "pqmsg: post-quantum messaging you run yourself")
    write("architecture", 330, architecture, "pqmsg architecture")
    write("transport", 412, transport, "The pqmsg transport handshake")
    write("pqxdh", 340, pqxdh, "PQXDH key agreement")
    write("ratchet", 300, ratchet, "The ML-KEM Double Ratchet")
    print("wrote", sorted(p.name for p in OUT.glob("*.svg")))
