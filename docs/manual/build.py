#!/usr/bin/env python3
"""Builds the VectorCore IMS operator manual (PDF) from the example config files.

Usage: python3 docs/manual/build.py <repo> <out.pdf>
Needs reportlab and the DejaVu fonts (fonts-dejavu-core).
"""
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Flowable, Frame, KeepTogether, NextPageTemplate, PageBreak,
                                PageTemplate, Paragraph, Preformatted, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String

REPO = Path(sys.argv[1])
OUT = Path(sys.argv[2])

F = "/usr/share/fonts/truetype/dejavu/"
pdfmetrics.registerFont(TTFont("Sans", F + "DejaVuSans.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Bold", F + "DejaVuSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Oblique", F + "DejaVuSans-Oblique.ttf"))
pdfmetrics.registerFont(TTFont("Mono", F + "DejaVuSansMono.ttf"))
pdfmetrics.registerFont(TTFont("Mono-Bold", F + "DejaVuSansMono-Bold.ttf"))
from reportlab.pdfbase.pdfmetrics import registerFontFamily
registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Oblique", boldItalic="Sans-Bold")
registerFontFamily("Mono", normal="Mono", bold="Mono-Bold", italic="Mono", boldItalic="Mono-Bold")

INK = colors.HexColor("#14161a")
MUTE = colors.HexColor("#5b6472")
BLUE = colors.HexColor("#1f5fd6")
AMBER = colors.HexColor("#b86e00")
GREEN = colors.HexColor("#14895a")
GREY = colors.HexColor("#7a8494")
RULE = colors.HexColor("#d5dae1")
TINT = colors.HexColor("#f2f5f9")
NAVY = colors.HexColor("#0e1116")

st = {
    "body": ParagraphStyle("body", fontName="Sans", fontSize=9.5, leading=13.5, textColor=INK, spaceAfter=6),
    "small": ParagraphStyle("small", fontName="Sans", fontSize=8, leading=10.5, textColor=INK),
    "cell": ParagraphStyle("cell", fontName="Sans", fontSize=7.8, leading=10, textColor=INK),
    "cellm": ParagraphStyle("cellm", fontName="Mono", fontSize=7.2, leading=9.2, textColor=INK),
    "cellh": ParagraphStyle("cellh", fontName="Sans-Bold", fontSize=7.8, leading=10, textColor=MUTE),
    "h1": ParagraphStyle("h1", fontName="Sans-Bold", fontSize=20, leading=24, textColor=INK, spaceBefore=0, spaceAfter=10, keepWithNext=1),
    "h2": ParagraphStyle("h2", fontName="Sans-Bold", fontSize=13, leading=16, textColor=INK, spaceBefore=14, spaceAfter=6, keepWithNext=1),
    "h3": ParagraphStyle("h3", fontName="Sans-Bold", fontSize=10.5, leading=13, textColor=BLUE, spaceBefore=10, spaceAfter=4, keepWithNext=1),
    "code": ParagraphStyle("code", fontName="Mono", fontSize=7.3, leading=9.3, textColor=INK, backColor=TINT,
                           borderPadding=(5, 6, 5, 6), spaceBefore=4, spaceAfter=10, leftIndent=6, rightIndent=6),
    "codecont": ParagraphStyle("codecont", fontName="Mono", fontSize=7.3, leading=9.3, textColor=INK, backColor=TINT,
                               borderPadding=(0, 6, 5, 6), spaceBefore=0, spaceAfter=10, leftIndent=6, rightIndent=6),
    "bullet": ParagraphStyle("bullet", fontName="Sans", fontSize=9.5, leading=13.5, textColor=INK, leftIndent=14,
                             bulletIndent=4, spaceAfter=3),
    "cap": ParagraphStyle("cap", fontName="Sans-Oblique", fontSize=8, leading=10.5, textColor=MUTE, spaceAfter=10),
    "toc1": ParagraphStyle("toc1", fontName="Sans-Bold", fontSize=9.5, leading=13, leftIndent=0),
    "toc2": ParagraphStyle("toc2", fontName="Sans", fontSize=8.5, leading=11, leftIndent=16, textColor=MUTE),
}

W, PH = letter
M = 0.75 * inch
FW = W - 2 * M


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def code_inline(s):
    """`x` in text becomes monospace."""
    out, parts = [], s.split("`")
    for i, p in enumerate(parts):
        out.append(f'<font face="Mono" size="8.6">{esc(p)}</font>' if i % 2 else esc(p))
    return "".join(out)


def P(text, style="body"):
    return Paragraph(code_inline(text), st[style])


def B(items):
    return [Paragraph(code_inline(t), st["bullet"], bulletText="•") for t in items]


class H(Paragraph):
    """A heading that goes into the table of contents."""

    def __init__(self, text, level):
        super().__init__(esc(text), st["h1" if level == 0 else "h2"])
        self.level = level
        self.toc_text = text


# ---------------------------------------------------------------- config parsing

COMMON = ["log", "shutdown_timeout", "sip", "transactions", "diameter", "api"]

SUPP = {
    "shutdown_timeout": "On stop (SIGTERM), how long the servers get to finish before the program exits.",
    "sip.max_tcp_connections": "Most TCP connections open at once.",
    "sip.tcp_idle_timeout": "A TCP connection with no traffic for this long is closed.",
    "sip.tcp_connect_timeout": "Longest wait to open a TCP connection to a next hop.",
    "sip.tcp_write_timeout": "Longest wait to write a message on a TCP connection.",
    "sip.listen": "The SIP address and port.",
    "transactions": "SIP transaction limits and timers.",
    "transactions.max": "Most SIP transactions held at once.",
    "transactions.t1": "RFC 3261 T1, the round-trip estimate that retransmission timers start from.",
    "transactions.t2": "RFC 3261 T2, the longest retransmission interval.",
    "transactions.t4": "RFC 3261 T4, the longest time a message stays in the network.",
    "transactions.timer_d": "RFC 3261 Timer D: how long a failed INVITE's client transaction waits for retransmitted responses.",
    "transactions.timer_c": "RFC 3261 Timer C: a proxied INVITE with no final response after this is cancelled.",
    "log": "Logging.",
    "sip": "The SIP listener and its limits.",
    "diameter": "Diameter connections (to the HSS for Cx, to the PCRF for Rx), directly or through a DRA.",
    "diameter.local_fqdn": "Our Origin-Host.",
    "diameter.local_realm": "Our Origin-Realm.",
    "diameter.destination_realm": "Destination-Realm of our requests.",
    "diameter.peers": "Diameter peers (HSS, PCRF or DRA): a name, the peer's Origin-Host (fqdn), its address and the transport.",
    "diameter.dial_timeout": "Longest wait to connect to a peer.",
    "diameter.capability_timeout": "Longest wait for the peer's answer to our Capabilities-Exchange-Request.",
    "diameter.disconnect_timeout": "On stop, longest wait for the answer to our Disconnect-Peer-Request.",
    "diameter.max_message_bytes": "Largest Diameter message accepted.",
    "diameter.queue_length": "Requests waiting to be sent on one peer connection.",
    "api": "The management API, the web UI and metrics.",
    "api.listen": None,
    "api.read_timeout": "Longest time to read one API request.",
    "api.idle_timeout": "Idle keep-alive connections are closed after this.",
    "ims.dns_server": "DNS server used to find next hops (RFC 3263).",
    "scscf:ims.dns_server": None,
    "ims.dns_timeout": "Longest wait for a DNS answer.",
    "routing.icscf": "The I-CSCF that requests for our home domains are sent to.",
    "routing.home_domains": "Our domains: a Request-URI in one of them goes to the I-CSCF.",
    "routing.local_number_analysis.enabled": "Turns this step on or off.",
    "routing.static.enabled": "Turns this step on or off.",
    "routing.enum.enabled": "Turns this step on or off.",
    "routing.enum.suffix": "The ENUM domain numbers are looked up under.",
    "registration.max_expires": "Longest registration; a longer request is cut to this.",
    "additional_data.keep": "How long the links of a call keep working.",
    "additional_data.languages": "Languages spoken at contact_uri (RFC 7852 provider information).",
    "additional_data.provider_id_series": "domain or NENA: how provider_id is to be read.",
    "additional_data.cert_file": "TLS certificate (PEM) for listen.",
    "additional_data.key_file": "Its private key (PEM).",
    "ecscf:emergency": "Emergency call handling and routing.",
    "ecscf:emergency.oli": "\"\" or the two-digit originating line information.",
    "cx": "Cx to the HSS, over the peers of the diameter section.",
    "restoration": "P-CSCF restoration (TS 23.380).",
    "rx.retry_interval": "A call's end that the PCRF did not confirm is sent again this often, for retry_for.",
    "rx.retry_for": "How long to keep retrying, so the PCRF can free the voice bearer; 0s: never.",
    "n5.retry_interval": "A call's end that the PCF did not confirm is sent again this often, for retry_for.",
    "n5.retry_for": "How long to keep retrying, so the PCF can free the QoS flow; 0s: never.",
    "rx.enabled": "Rx to the PCRF on or off. With false, the rest of rx and all of diameter may be left out.",
    "rtpengine.enabled": "Media through rtpengine on or off. With false, the rest of the section may be left out.",
    "emergency.routes": "Where each emergency service goes, tried in order (see the target kinds above).",
    "routing.local_number_analysis.rules": "Each rule: a POSIX ERE matched against the dialled digits, and the prefix added.",
    "routing.static.rules": "Each rule: a pattern on the E.164 number, and either uri (new Request-URI, {number} is the number) or route (next hop).",
    "ims.scscf": None,
}
OVR = {"rx.retry_interval", "rx.retry_for", "n5.retry_interval", "n5.retry_for"}
# A comment block that belongs to the key above it rather than the one below.
MOVE_UP = {"ipsec.server_port"}


def parse_yaml(path, role=""):
    """Rows of (path, example, description, depth, is_section) in file order."""
    lines = Path(path).read_text().splitlines()
    rows, stack, block = [], [], []
    i = 0
    header_done = False
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        if not s:
            block = []
            i += 1
            header_done = True
            continue
        indent = len(raw) - len(raw.lstrip())
        if s.startswith("#"):
            text = s.lstrip("#").strip()
            if not header_done and indent == 0 and not rows:
                i += 1
                continue
            m = re.match(r"^([a-z_]+):\s*(.*?)\s{2,}#\s*(.*)$", text)
            if m and indent > 0:
                # A commented-out alternative.
                parent = ".".join(p for _, p in stack if True)
                rows.append(dict(path=(parent + "." if parent else "") + m.group(1), ex=m.group(2),
                                 desc="Alternative, commented out in the example: " + m.group(3) + ".",
                                 depth=len(stack), section=False, alt=True))
                i += 1
                continue
            if indent >= 20 and rows:  # continuation of an inline comment
                rows[-1]["desc"] += " " + text
            else:
                block.append(text)
            i += 1
            continue
        header_done = True
        m = re.match(r"^(\s*)([a-z_0-9]+):\s*(.*)$", raw)
        if not m:
            i += 1
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        key = m.group(2)
        rest = m.group(3)
        val, inline = split_comment(rest)
        path = ".".join([p for _, p in stack] + [key])
        desc_parts = []
        if block and path in MOVE_UP and rows:
            rows[-1]["desc"] = (rows[-1]["desc"] + " " + " ".join(block)).strip()
            block = []
        is_section = val == ""
        ex = val
        # list children
        j = i + 1
        child_lines = []
        if is_section:
            while j < len(lines):
                r2 = lines[j]
                if not r2.strip():
                    j += 1
                    continue
                ind2 = len(r2) - len(r2.lstrip())
                if ind2 <= indent:
                    break
                child_lines.append((j, r2))
                j += 1
            first = next((r for _, r in child_lines if not r.strip().startswith("#")), "")
            keyed = any(re.match(r"^\s*[a-z_0-9]+:", r) for _, r in child_lines if not r.strip().startswith("#"))
            if first.strip().startswith("-") or (child_lines and not keyed):
                is_section = False
                ex = "\n".join(split_comment(r.rstrip())[0] if not r.strip().startswith("#") else ""
                               for _, r in child_lines).strip("\n")
                ex = "\n".join(l for l in ex.splitlines() if l.strip())
                ex = dedent(ex)
                tail = [split_comment(r)[1] for _, r in child_lines if split_comment(r)[1]]
                if tail:
                    inline = (inline + " " if inline else "") + " ".join(tail)
                i = j - 1
        supp = SUPP[role + ":" + path] if role + ":" + path in SUPP else SUPP.get(path, "")
        parts = [supp] if path in OVR else [supp or "", " ".join(block), inline]
        desc = " ".join(sentence(x) for x in parts if x).strip()
        rows.append(dict(path=path, ex=ex, desc=desc, depth=len(stack), section=is_section, alt=False))
        block = []
        if is_section:
            stack.append((indent, key))
        i += 1
    return rows


def sentence(t):
    t = t.strip()
    if not t:
        return t
    if t[0].islower() and not t.startswith(("e.g", "http", "hss:", "pcrf:", "psap:", "tel:")):
        t = t[0].upper() + t[1:]
    if t[-1] not in ".:;)!?\"'":
        t += "."
    return t


def dedent(s):
    ls = s.splitlines()
    n = min((len(l) - len(l.lstrip()) for l in ls if l.strip()), default=0)
    return "\n".join(l[n:] for l in ls)


def split_comment(s):
    q = None
    for k, c in enumerate(s):
        if c in "\"'" and (q is None or q == c):
            q = None if q else c
        if c == "#" and q is None and (k == 0 or s[k - 1] in " \t"):
            return s[:k].rstrip(), s[k + 1:].strip()
    return s.rstrip(), ""


def restart_set(role):
    src = (REPO / f"roles/{role}/config.go").read_text()
    common = re.search(r"CommonRestart = \[\]string\{(.*?)\}", (REPO / "internal/config/sections.go").read_text(), re.S).group(1)
    paths = set(re.findall(r'"([a-z_.0-9]+)"', common))
    m = re.search(r"var RestartPaths = (.*?)\n\n", src, re.S)
    paths |= set(re.findall(r'"([a-z_.0-9]+)"', m.group(1)))
    if role in ("ecscf", "bgcf", "ibcf"):
        paths.discard("diameter")
    return paths


def needs_restart(path, rs):
    parts = path.split(".")
    return any(".".join(parts[:k]) in rs for k in range(1, len(parts) + 1))


def settings_table(rows, rs, mark_restart=True):
    data = [[Paragraph("Setting", st["cellh"]), Paragraph("Example", st["cellh"]),
             Paragraph("Meaning", st["cellh"]), Paragraph("Restart", st["cellh"])]]
    styles = []
    for r in rows:
        name = r["path"]
        indent = "&nbsp;" * 3 * r["depth"]
        leaf = name.split(".")[-1]
        if r["section"]:
            label = f'{indent}<font face="Mono-Bold">{esc(leaf)}</font>'
            styles.append(("BACKGROUND", (0, len(data)), (-1, len(data)), TINT))
        else:
            label = f'{indent}<font face="Mono">{esc(leaf)}</font>'
        ex = esc(r["ex"]).replace("\n", "<br/>").replace(" ", "&nbsp;") if r["ex"] else ""
        rst = "yes" if (mark_restart and not r["section"] and needs_restart(name, rs)) else ""
        if r["section"] and mark_restart and needs_restart(name, rs) and name in rs:
            rst = "whole section"
        data.append([Paragraph(label, st["cell"]), Paragraph(ex, st["cellm"]),
                     Paragraph(code_inline(r["desc"]), st["cell"]), Paragraph(rst, st["cell"])])
    t = Table(data, colWidths=[1.7 * inch, 1.6 * inch, FW - 1.7 * inch - 1.6 * inch - 0.62 * inch, 0.62 * inch],
              repeatRows=1)
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK),
        ("LINEBELOW", (0, 1), (-1, -1), 0.25, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ] + styles))
    return t


def simple_table(head, rows, widths, mono_first=False):
    data = [[Paragraph(h, st["cellh"]) for h in head]]
    for r in rows:
        data.append([Paragraph(code_inline(c) if not (mono_first and k == 0) else f'<font face="Mono">{esc(c)}</font>',
                               st["cell"]) for k, c in enumerate(r)])
    t = Table(data, colWidths=widths, repeatRows=1, spaceAfter=8)
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK),
        ("LINEBELOW", (0, 1), (-1, -1), 0.25, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


# ---------------------------------------------------------------- ladder diagrams

KIND = {"sip": (BLUE, None), "dia": (AMBER, None), "http": (GREEN, None), "media": (GREY, (3, 2)), "ctl": (MUTE, (1, 2))}


CORE = ("P-CSCF", "I-CSCF", "S-CSCF", "E-CSCF", "LRF", "BGCF", "IBCF")


class Ladder(Flowable):
    """A SIP ladder diagram. msgs: (from, to, label, kind) or ("note", col, text)."""

    def __init__(self, cols, msgs, row=17):
        super().__init__()
        self.cols, self.msgs, self.row = cols, msgs, row
        self.width = FW
        self.height = 34 + row * len(msgs) + 8

    def wrap(self, aw, ah):
        return self.width, self.height

    def draw(self):
        c = self.canv
        n = len(self.cols)
        gap = self.width / n
        xs = [gap * (k + 0.5) for k in range(n)]
        top = self.height - 4
        c.setFont("Sans-Bold", 7.6)
        for x, name in zip(xs, self.cols):
            bw = min(gap - 6, 78)
            c.setFillColor(colors.HexColor("#e9eef6") if name in CORE else TINT)
            c.setStrokeColor(BLUE if name in CORE else RULE)
            c.roundRect(x - bw / 2, top - 20, bw, 18, 3, stroke=1, fill=1)
            c.setFillColor(INK)
            c.drawCentredString(x, top - 14, name)
        c.setStrokeColor(RULE)
        c.setLineWidth(0.8)
        for x in xs:
            c.line(x, top - 20, x, 4)
        y = top - 34
        for m in self.msgs:
            if m[0] == "note":
                _, col, text = m
                x = xs[self.cols.index(col)]
                c.setFont("Sans-Oblique", 6.8)
                tw = c.stringWidth(text, "Sans-Oblique", 6.8)
                left = x + 4 if x + 4 + tw < self.width else x - 4 - tw
                c.setFillColor(colors.white)
                c.rect(left - 2, y - 3, tw + 4, 10, stroke=0, fill=1)
                c.setFillColor(MUTE)
                c.drawString(left, y, text)
                y -= self.row
                continue
            a, b, label, kind = m
            x1, x2 = xs[self.cols.index(a)], xs[self.cols.index(b)]
            col, dash = KIND[kind]
            c.setStrokeColor(col)
            c.setFillColor(col)
            c.setLineWidth(1.1)
            c.setDash(*dash) if dash else c.setDash()
            d = 1 if x2 > x1 else -1
            c.line(x1, y, x2 - d * 4, y)
            c.setDash()
            if kind != "media":
                p = c.beginPath()
                p.moveTo(x2, y)
                p.lineTo(x2 - d * 6, y + 2.6)
                p.lineTo(x2 - d * 6, y - 2.6)
                p.close()
                c.drawPath(p, stroke=0, fill=1)
            c.setFont("Sans", 6.9)
            span = abs(x2 - x1) - 6
            text = label
            while c.stringWidth(text, "Sans", 6.9) > max(span, 40) and len(text) > 4:
                text = text[:-2]
            if text != label:
                text = text.rstrip() + "…"
            c.setFillColor(INK)
            c.drawCentredString((x1 + x2) / 2, y + 3, text)
            y -= self.row


def ladder_h(head, *a):
    return ladder(*a, head=head)


def ladder(title, cols, msgs, caption, head=None):
    return KeepTogether(([head] if head else []) + [Paragraph(esc(title), st["h3"]), Ladder(cols, msgs),
                                                     Paragraph(code_inline(caption), st["cap"])])


# ---------------------------------------------------------------- overview drawing

def overview_drawing():
    d = Drawing(FW, 300)
    sx = FW / 1160.0
    sy = 300 / 700.0

    def X(v): return v * sx

    def Y(v): return 300 - v * sy

    nodes = [("Phone (LTE)", 80, 250, 0), ("Phone (5G)", 80, 380, 0), ("PGW / UPF", 250, 315, 0), ("PCRF", 300, 90, 0),
             ("PCF", 480, 90, 0), ("P-CSCF", 470, 315, 1), ("rtpengine", 470, 560, 0), ("I-CSCF", 720, 190, 1),
             ("S-CSCF", 720, 410, 1), ("E-CSCF", 720, 610, 1), ("HSS", 960, 190, 0), ("TAS", 960, 330, 0),
             ("SMSC", 960, 420, 0), ("BGCF / trunk", 960, 505, 0), ("PSAP", 960, 615, 0)]
    edges = [((155, 250), (175, 302), GREY, "", None), ((155, 380), (175, 328), GREY, "", None),
             ((325, 315), (395, 315), BLUE, "Gm", (360, 300)), ((545, 300), (645, 203), BLUE, "REGISTER", (575, 238)),
             ((545, 330), (645, 400), BLUE, "calls", (610, 352)), ((705, 217), (705, 383), BLUE, "Mw", (690, 300)),
             ((795, 190), (885, 190), AMBER, "Cx", (840, 178)), ((795, 398), (885, 205), AMBER, "Cx", (852, 290)),
             ((795, 412), (885, 335), BLUE, "ISC", (842, 362)), ((795, 422), (885, 420), BLUE, "ISC", (840, 410)),
             ((795, 432), (885, 505), BLUE, "routing", (835, 488)), ((520, 342), (650, 583), BLUE, "emergency", (612, 462)),
             ((795, 610), (885, 615), BLUE, "SIP", (840, 600)), ((300, 117), (440, 288), AMBER, "Rx", (355, 205)),
             ((480, 117), (495, 288), GREEN, "N5", (505, 205)), ((470, 342), (470, 533), MUTE, "ng", (482, 444))]
    d.add(Rect(X(385), Y(655), X(430), 515 * sy, rx=6, ry=6, fillColor=colors.HexColor("#f4f7fb"),
               strokeColor=colors.HexColor("#b9c6da"), strokeDashArray=(3, 3)))
    d.add(String(X(400), Y(168), "VectorCore IMS", fontName="Sans-Bold", fontSize=7.5, fillColor=MUTE))
    for (a, b, col, lab, lp) in edges:
        d.add(Line(X(a[0]), Y(a[1]), X(b[0]), Y(b[1]), strokeColor=col, strokeWidth=1.2))
        if lab:
            d.add(String(X(lp[0]), Y(lp[1]), lab, fontName="Sans", fontSize=6.8, fillColor=col, textAnchor="middle"))
    for pts in [((250, 342), (250, 560), (395, 560)), ((470, 587), (470, 672), (1085, 672), (1085, 505), (1035, 505)),
                ((1085, 615), (1035, 615))]:
        for p, q in zip(pts, pts[1:]):
            d.add(Line(X(p[0]), Y(p[1]), X(q[0]), Y(q[1]), strokeColor=GREY, strokeWidth=1, strokeDashArray=(3, 2)))
    d.add(String(X(780), Y(664), "RTP to the far end", fontName="Sans", fontSize=6.8, fillColor=GREY, textAnchor="middle"))
    d.add(String(X(322), Y(551), "RTP", fontName="Sans", fontSize=6.8, fillColor=GREY, textAnchor="middle"))
    for (t, x, y, ours) in nodes:
        w, h = 150 * sx, 54 * sy
        d.add(Rect(X(x) - w / 2, Y(y) - h / 2, w, h, rx=3, ry=3,
                   fillColor=colors.HexColor("#e9eef6") if ours else colors.white,
                   strokeColor=BLUE if ours else colors.HexColor("#9aa4b2"), strokeWidth=1.2 if ours else 0.8))
        d.add(String(X(x), Y(y) - 3, t, fontName="Sans-Bold", fontSize=7.5, fillColor=INK, textAnchor="middle"))
    return d


# ---------------------------------------------------------------- document

class Doc(BaseDocTemplate):
    def __init__(self, fn):
        super().__init__(fn, pagesize=letter, leftMargin=M, rightMargin=M, topMargin=0.8 * inch, bottomMargin=0.8 * inch,
                         title="VectorCore IMS Operator Manual", author="VectorCore", subject="IMS core: settings, call flows, iFCs")
        fr = Frame(M, 0.8 * inch, FW, PH - 1.6 * inch, id="f")
        self.addPageTemplates([PageTemplate("cover", [Frame(0, 0, W, PH, id="c", leftPadding=0, rightPadding=0,
                                                            topPadding=0, bottomPadding=0)], onPage=self.cover),
                               PageTemplate("body", [fr], onPage=self.page)])

    def cover(self, c, doc):
        c.saveState()
        c.setFillColor(NAVY)
        c.rect(0, 0, W, PH, stroke=0, fill=1)
        c.setFillColor(colors.HexColor("#4c8dff"))
        c.rect(M, PH - 2.9 * inch, 0.9 * inch, 4, stroke=0, fill=1)
        c.setFillColor(colors.white)
        c.setFont("Sans-Bold", 34)
        c.drawString(M, PH - 3.6 * inch, "VectorCore IMS")
        c.setFont("Sans", 20)
        c.drawString(M, PH - 4.05 * inch, "Operator manual")
        c.setFillColor(colors.HexColor("#c3cad6"))
        c.setFont("Sans", 11)
        y = PH - 4.7 * inch
        for line in ["P-CSCF, I-CSCF, S-CSCF and E-CSCF for VoLTE and VoNR",
                     "Settings of every config file, call flows with and without a TAS,",
                     "and initial filter criteria (iFC) examples"]:
            c.drawString(M, y, line)
            y -= 16
        c.setFont("Sans", 9)
        c.setFillColor(colors.HexColor("#8b95a7"))
        c.drawString(M, 1.3 * inch, "Version 0.1.0 (alpha), 8 December 2026. Written from the example config files and the code;")
        c.drawString(M, 1.3 * inch - 13, "behaviour follows 3GPP Release 17 (TS 24.229 V17.19.0 and the versions in docs/specs.md).")
        c.restoreState()

    def page(self, c, doc):
        c.saveState()
        c.setFont("Sans", 7.5)
        c.setFillColor(MUTE)
        c.drawString(M, 0.5 * inch, "VectorCore IMS operator manual")
        c.drawRightString(W - M, 0.5 * inch, str(doc.page))
        c.setStrokeColor(RULE)
        c.line(M, 0.62 * inch, W - M, 0.62 * inch)
        c.restoreState()

    def afterFlowable(self, f):
        if isinstance(f, H):
            key = "h%d" % id(f)
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(f.toc_text, key, level=f.level, closed=f.level > 0)
            self.notify("TOCEntry", (f.level, f.toc_text, self.page, key))


def ex_file(role):
    return REPO / f"config/{role}.example.yaml"


story = [Spacer(1, 1), NextPageTemplate("body"), PageBreak()]
toc = TableOfContents()
toc.levelStyles = [st["toc1"], st["toc2"]]
story += [Paragraph("Contents", st["h1"]), toc, PageBreak()]

# 1 Overview -------------------------------------------------------
story += [H("1  Overview", 0)]
story += [P("VectorCore IMS is an IMS core for VoLTE and VoNR, written in Go. Each CSCF is its own program with its own "
            "config file, web UI and REST API. It is alpha software: registration and calls between phones and to outside "
            "numbers are tested in a lab with real phones; some features are built and unit-tested only. The README's Status "
            "table says which.")]
story += [overview_drawing(),
          P("The core as deployed: SIP (blue) passes through our four programs (shaded); the HSS, PCRF and PCF are asked "
            "over Diameter (amber) or HTTP/2 (green); voice (dashed) goes through rtpengine, never through a CSCF.", "cap")]
story += [H("The programs", 1)]
story += [simple_table(["Program", "Does", "Talks to"], [
    ["P-CSCF", "The phone's first hop. IPsec with the phone (sec-agree), Path and Service-Route handling, emergency call "
               "detection, policy for voice bearers (Rx to the PCRF for LTE, N5 to the PCF for 5G), media through rtpengine "
               "(with transcoding), NAT keep-alives, flood limit, session timers.",
     "Phones, I-CSCF, S-CSCF, E-CSCF, PCRF, PCF, rtpengine"],
    ["I-CSCF", "Entry point of the home network. Finds the S-CSCF of a user with the HSS: UAR for REGISTER, LIR for "
               "requests to users; picks an S-CSCF by capabilities for a new registration, and another one when the "
               "assigned S-CSCF fails (S-CSCF restoration). Requests an application server starts for a user "
               "(Route with orig) go to that user's S-CSCF.",
     "P-CSCF, S-CSCF, HSS"],
    ["S-CSCF", "Registrar and session controller. IMS AKA authentication (MAR), user profile (SAR), reg event, iFCs and "
               "ISC to application servers, routing of calls (static rules, ENUM, default route), network-initiated "
               "deregistration (RTR), profile updates (PPR), session release, P-CSCF restoration; forks calls to every "
               "phone of a shared number; serves requests an application server starts for a user, registered or not.",
     "I-CSCF, P-CSCF, HSS, TAS, SMSC, BGCF or trunk"],
    ["E-CSCF", "Emergency calls. Chooses a PSAP by service URN, tries the next on no answer or failure, follows 302s, sends "
               "OPTIONS heartbeats, passes location on and serves RFC 7852 additional data.",
     "P-CSCF, PSAPs, IBCF, BGCF, LRF"],
    ["BGCF", "Exit for telephone numbers the S-CSCF cannot place (its `default_route`): a static route table by number "
             "prefix, exits tried in order. Not in the call after the first request (no Record-Route).",
     "S-CSCF, E-CSCF, MGCF, IBCF, trunks"],
    ["IBCF", "Border to carriers and other IP networks, as a B2BUA: an inside and an outside address, peers known by "
             "address, topology hiding, screening of headers by trust, privacy, media through rtpengine (with "
             "transcoding). Calls out come from the BGCF; calls in go to a pool of I-CSCFs.",
     "BGCF, I-CSCF, E-CSCF, carriers, rtpengine"],
    ["LRF", "Lab only, optional. The location retrieval function: the E-CSCF asks it first; it answers 300 with the "
            "PSAPs to use and the caller's position from the GMLC as a PIDF-LO. No web UI or API: logs only.",
     "E-CSCF, GMLC"],
], [0.8 * inch, FW - 0.8 * inch - 1.9 * inch, 1.9 * inch])]
story += [H("Interfaces", 1)]
story += [simple_table(["Interface", "Between", "Protocol", "Carries"], [
    ["Gm", "Phone and P-CSCF", "SIP over IPsec", "Registration, calls, SMS"],
    ["Mw", "P-CSCF, I-CSCF, S-CSCF", "SIP", "Registrations and calls inside the core"],
    ["Cx", "I-CSCF, S-CSCF and HSS", "Diameter", "UAR, LIR, MAR, SAR; RTR and PPR from the HSS"],
    ["ISC", "S-CSCF and application servers", "SIP", "Requests the iFCs select; third-party REGISTER"],
    ["Rx", "P-CSCF and PCRF", "Diameter", "Media of each call, so the PGW gets a QCI 1 voice bearer; signalling bearer loss"],
    ["N5", "P-CSCF and PCF", "HTTP/2, JSON (TS 29.514)", "The same for phones on 5G: a 5QI 1 QoS flow"],
    ["ng", "P-CSCF and rtpengine", "bencode over UDP", "Offer, answer and delete per call"],
    ["Mi", "S-CSCF and BGCF", "SIP", "Calls to numbers outside our users"],
    ["Mj, Mk, Mm", "BGCF and MGCF, other BGCF, other IP network", "SIP", "The same, to the exit the BGCF chose"],
    ["Mx", "BGCF, I-CSCF, E-CSCF and IBCF", "SIP", "Calls to and from other networks, inside our network"],
    ["Ici, Izi", "IBCF and another network's IBCF or a carrier", "SIP; RTP through rtpengine",
     "The same calls, outside: a separate dialog, our addresses hidden"],
    ["E-CSCF to PSAP", "E-CSCF and PSAP, IBCF or BGCF", "SIP; HTTPS (RFC 7852)", "Emergency calls and heartbeats"],
    ["Ml", "E-CSCF and LRF", "SIP", "The emergency request; a 300 with the PSAPs and the location"],
    ["Le", "LRF and GMLC", "OMA MLP 3.5 over HTTP", "The caller's position (eme_lir, eme_lia)"],
], [1.0 * inch, 1.75 * inch, 1.35 * inch, FW - 4.1 * inch], mono_first=True)]
story += [PageBreak()]

# 2 Installing and running -------------------------------------------
story += [H("2  Installing and running", 0)]
story += [H("Building", 1)]
story += [Preformatted("make build      # bin/pcscf ... bin/bgcf, bin/ibcf, bin/lrf (rebuilds the web UI; needs Node)\n"
                       "make test       # gofmt, go vet, tests with the race detector\n"
                       "go build ./cmd/...   # without Node", st["code"])]
story += [P("Go 1.26 is needed. Each binary takes `-c <file>` (config), `-d` (also log to the console), `-v` (version) "
            "and `-openapi` (print the API description).")]
story += [H("systemd", 1)]
story += [P("The `systemd/` folder has a unit for each program. They expect the binary in `/opt/vectorcore/bin/` and the "
            "config in `/opt/vectorcore/etc/<role>.yaml`, run as root so the Settings page can save the file and its "
            "`.bak` there, and log to `/var/log/vectorcore/` when `log.file` is set. The P-CSCF needs CAP_NET_ADMIN for "
            "IPsec; with `ipsec.enabled: false` it needs no privilege.")]
story += [Preformatted("systemctl enable --now vectorcore-pcscf\n"
                       "systemctl reload vectorcore-pcscf   # re-reads the config file (SIGHUP)", st["code"])]
story += [H("Config file rules", 1)]
story += B([
    "Every setting is required, except the few whose description says what applies when it is left out. A missing or invalid value stops the program at start "
    "and every problem is reported at once. (The P-CSCF allows leaving out the rest of `rx`, `diameter`, `ipsec` and "
    "`rtpengine` when that feature is off.)",
    "Durations are written with a unit: `500ms`, `5s`, `4m`, `2h`.",
    "Addresses are IP:port. `sip.listen` is one address, not 0.0.0.0, because it goes into headers.",
    "The example files use documentation addresses (192.0.2.0/24, 198.51.100.0/24) and example.net names: replace them all.",
    "Timers and limits in the examples are local choices unless a comment names the spec they come from.",
])
story += [H("Changing settings while running", 1)]
story += [P("The Settings page of the web UI edits the config file. Saving checks the whole file, keeps the old one as "
            "`<file>.bak`, writes only the changed values (comments and layout stay), re-reads the file and puts in use "
            "what can be without a restart. SIGHUP (`systemctl reload`) does the same for a file edited by hand. Settings "
            "marked “yes” in the Restart column of the tables below take effect only after a restart; the page says when "
            "one is needed. The `api` section cannot be changed from the page.")]
story += [P("The API and web UI have no login yet, and the Settings page can change everything but `api`. Keep "
            "`api.listen` on 127.0.0.1 or a management network.")]
story += [H("Management API", 1)]
story += [simple_table(["Path", "Programs", "What"], [
    ["/api/v1/health", "all", "Liveness"],
    ["/api/v1/status", "all", "Counters and state shown on the overview page"],
    ["/api/v1/logs", "all", "The most recent log records (log.recent of them)"],
    ["/api/v1/settings", "all", "GET reads the config file, PUT saves it"],
    ["/api/v1/registrations", "P-CSCF, S-CSCF", "Phones (P-CSCF) or users (S-CSCF); on the S-CSCF DELETE deregisters a "
                                                "user when registration.admin_deregister is on"],
    ["/api/v1/calls", "P-CSCF, S-CSCF, E-CSCF, IBCF", "Active calls; on the E-CSCF DELETE releases one when "
                                                       "calls.admin_release is on; on the IBCF DELETE releases one"],
    ["/metrics", "all", "Prometheus metrics"],
], [1.6 * inch, 1.45 * inch, FW - 3.05 * inch], mono_first=True)]
story += [PageBreak()]

# 3 Common sections ----------------------------------------------------
pc_rows = parse_yaml(ex_file("pcscf"), "pcscf")
story += [H("3  Settings common to all programs", 0)]
story += [P("These sections have the same meaning in every config file. Only the example values differ (the I-CSCF and "
            "S-CSCF ports, for one). The E-CSCF, BGCF and IBCF have no `diameter` section; the LRF has no `api` and no "
            "`log.recent`. The Restart column shows settings put in use "
            "only at start.")]
common_rows = [r for r in pc_rows if r["path"].split(".")[0] in COMMON]
story += [settings_table(common_rows, restart_set("pcscf"))]
story += [Spacer(1, 6), P("On the I-CSCF and S-CSCF, `diameter.destination_realm` is the HSS's realm and the peers carry "
                          "Cx; on the P-CSCF it is the PCRF's realm and the peers carry Rx. `watchdog_interval` below 6 s "
                          "risks false failovers (RFC 3539 §3.4.1). After a lost link the P-CSCF waits for three answered "
                          "watchdogs before new calls use the peer again.")]
story += [PageBreak()]

ROLE_INTRO = {
    "pcscf": ("4  P-CSCF settings", "File `pcscf.yaml`. The P-CSCF is the only program phones talk to. Sections `ipsec`, "
              "`rx`, `n5` and `rtpengine` can each be turned off; with one off, the rest of that section may be left out "
              "(for `n5`, keep `emergency.n5_no_answer` empty)."),
    "icscf": ("5  I-CSCF settings", "File `icscf.yaml`. The I-CSCF needs its trust domain, the list of S-CSCFs it may "
              "choose for a new registration, and Cx to the HSS."),
    "scscf": ("6  S-CSCF settings", "File `scscf.yaml`. Besides registration and Cx, the S-CSCF holds the routing for "
              "numbers no application server takes, and the ISC behaviour towards application servers (chapter 9)."),
    "ecscf": ("7  E-CSCF settings", "File `ecscf.yaml`. The E-CSCF needs no Diameter. Emergency routes are tried in order; "
              "a service without its own route uses the one above it (`urn:service:sos.fire` uses `urn:service:sos`)."),
}
ROLE_NOTES = {
    "pcscf": [
        "`ims.core` must list every I-CSCF, S-CSCF and E-CSCF address: only these are trusted, whatever DNS says. "
        "E-CSCF addresses in `emergency.ecscf` must be in it too.",
        "`ipsec.client_ports` needs at least three ports, because the port changes when the phone renews its SAs. "
        "Open `server_port` and the client ports towards the phones.",
        "With both `rx` and `n5` on, a phone whose REGISTER carries `P-Access-Network-Info: 3GPP-NR-...` uses N5 and "
        "every other phone Rx. With only one on, every phone uses it.",
        "`n5` departs from the spec in places (no TLS on the callback server, no OAuth2, signalling flows without ports): "
        "see docs/quirks.md.",
        "`rtpengine.servers` is rtpengine's listen-ng address. The control port has no login: let only the P-CSCF reach it.",
        "`emergency.unregistered: true` lets anyone who can reach the P-CSCF call the E-CSCF; it needs `guest_call_limit`.",
        "`ims.scscf_restoration` (on when left out): when the S-CSCF does not answer, a call from a phone gets 504 after "
        "`ims.scscf_timeout` (4 s), other requests after 64 × `transactions.t1` (32 s). The 504 tells the phone to register "
        "again (log line `S-CSCF does not answer`). With a second S-CSCF and `scscf_restoration` on in the I-CSCF and the HSS, "
        "the phone moves to it. With only one, its registration fails until that S-CSCF is back. It has nothing to do with "
        "`rx.restoration`, which is P-CSCF restoration.",
    ],
    "icscf": [
        "The S-CSCF URIs in `ims.scscf` must be exactly the Server-Name the HSS has for each S-CSCF (their `ims.name`).",
        "`scscf_register_timeout` must be less than 64 × `transactions.t1` (32 s with t1 500 ms).",
        "With `scscf_restoration: true`, when the S-CSCF the HSS has assigned does not answer (a REGISTER also on 3xx "
        "or 480), the I-CSCF asks the HSS for capabilities (UAR or LIR with User-Authorization-Type "
        "REGISTRATION_AND_CAPABILITIES) and sends the request to another S-CSCF from `ims.scscf`. The HSS must support "
        "IMS restoration; one that names the same S-CSCF again leaves the failure as it was. A request to an "
        "application server hosting a PSI is never moved. A call to a user waits for the S-CSCF's transaction "
        "timeout (32 s with t1 500 ms) unless the connection is refused at once.",
        "`transit_route` (normally the BGCF) takes calls to telephone numbers the HSS does not know, such as ported-out "
        "numbers; the BGCF's routes then place them. The BGCF must list the I-CSCF in its `ims.trusted`. Empty: 404.",
        "`psi_subdomains` lists domains of services hosted on an application server (Public Service Identities, such as "
        "a conference factory on the TAS). A request to one skips the HSS and goes straight to the server that "
        "`dns_server` resolves it to; that DNS must give the server, not the I-CSCF. Our phones reach these domains "
        "through the S-CSCF: listed in its `home_domains` they come through the I-CSCF, otherwise the S-CSCF resolves "
        "them itself. `ioi` names our network in the type 3 IOI towards the server.",
    ],
    "scscf": [
        "`ims.name` must match the S-CSCF name that the HSS and the I-CSCF use (`ims.scscf` there), with no user part.",
        "Routing order for a request no application server takes: local number analysis (if on), static rules, ENUM, "
        "then `default_route`. Numbers in our `home_domains` go to the I-CSCF; other domains are found by DNS.",
        "`local_number_analysis` is a lab quirk, off by default: the spec leaves local numbers to an application server. "
        "See docs/quirks.md.",
        "`isc.as_response_timeout` must be less than 64 × `transactions.t1`. `isc.record_route: true` is needed for "
        "session release and charging.",
        "`registration.aka_version` sets the login challenge: `v1` (the default) offers AKAv1-MD5 only, `v2` AKAv2-SHA-256 "
        "only (older phones cannot register), `both` offers AKAv2-SHA-256 first and then AKAv1-MD5, as TS 33.203 asks. "
        "Try `both` with each phone model before using it: an old phone may not cope with two challenges. The log line "
        "`challenge answered` shows the algorithm each phone used. The HSS needs no change.",
        "`registration.reregistration_sar` (on when left out) tells the HSS of each re-registration too, so an HSS that lost "
        "a user's S-CSCF gets it back at the next one. If the HSS does not answer or refuses, the registration stays and "
        "the log has a warning; if the HSS names another S-CSCF, the registration ends and the phone is told to register again.",
        "`registration.scscf_restoration` (on when left out, with `reregistration_sar`) is S-CSCF restoration (TS 23.380 §4): "
        "the HSS stores what is needed of each registration, and nothing is kept on disk here. After a restart the S-CSCF "
        "holds nobody; the first call or request to or from a user brings the registration back from the HSS (log line "
        "`registration restored from the HSS`). The phone is then asked to register again within "
        "`registration.restored_expires` (10 minutes). When the HSS has nothing for the user, a call from the phone gets 504, "
        "which tells it to register again. Calls that were up at the restart are not restored. The HSS must support it too.",
        "`registration.admin_deregister: true` lets the API and the Users page deregister users; the API has no login yet.",
        "A number may be shared by several SIMs (private identities); a call to it rings all their phones at once "
        "(phones that send q values: highest first). There is no setting. The HSS must allow one number on several "
        "private identities.",
        "`restoration.method` is `none`, `hss` or `pcrf` (TS 23.380 §5.4, §5.5). It needs support in the MME and PGW and "
        "is unit-tested only. Leave it at `none` (and the P-CSCF's `rx.restoration` at `false`) until that support is "
        "confirmed: it ends the phone's registration here when its P-CSCF fails, and a phone the network does not then "
        "reconnect gets no calls until it registers again. It is not needed for S-CSCF restoration.",
    ],
    "ecscf": [
        "`ims.trusted` must hold the P-CSCFs that send emergency calls and the PSAPs, BGCFs and gateways that answer "
        "them, since their BYE and re-INVITE come to us.",
        "A target is either `psap` (a SIP URI with lr; optional `ibcf` in front and `plain_urn`) or `tel` with `bgcf`. "
        "`urn:service:sos` must have a route.",
        "`psap_timeout` must be less than 64 × `transactions.t1`. A PSAP that sends no response by then is given up and "
        "the next target tried; a 4xx or 5xx also moves on. If the PSAP given up answers after all, it gets the call "
        "(its 200 is passed to the phone, RFC 3261 §16.7) and the target tried since is cancelled.",
        "`additional_data` serves RFC 7852 data over HTTPS; the links work for `keep` and only from addresses in "
        "`ims.trusted`. With `provider_id_series: NENA`, `provider_id` is `urn:nena:companyid:<ID>`.",
        "`calls.admin_release: true` lets the API and web UI end an emergency call; leave it off where others reach the API.",
        "A `tel` target's `bgcf` can be our BGCF (chapter 6); it needs a route for that number.",
        "`emergency.lrf` (TS 24.229 §5.11.3), off by default: every emergency request goes to the LRF first. Its PSAPs are "
        "tried first, then the routes; no 3xx within `lrf.timeout`, or any other answer, sends the call to the routes at "
        "once. With `location_by_value` the LRF's PIDF-LO and Geolocation replace the request's body and location fields.",
    ],
    "bgcf": [
        "Point the S-CSCF's `routing.default_route` at the BGCF (a SIP URI with lr). Numbers the S-CSCF's static rules "
        "or ENUM place never reach it.",
        "`ims.trusted` lists the S-CSCFs, E-CSCFs and I-CSCFs that send to it. Requests over TCP come from the sender's host address, "
        "not always its `sip.listen`: trust the host address too where a host has several.",
        "A route's exits are tried in order. No response at all within `routing.target_timeout` (not even 100 Trying), a "
        "transport error, 408, 500, 503 or 504 gives the exit up and tries the next; any other answer (486, 404, 6xx) goes "
        "back to the caller. The Routes page shows each exit's counts and why it was last given up.",
        "The Request-URI is sent unchanged. A number with a ported-to routing number (`;rn=`, RFC 4694) is matched on "
        "that; the BGCF does not look numbers up itself (number portability is not built).",
        "Numbers in local format (no +) never go to another network (TS 24.229 §5.6.2): `routing.local_numbers` or 404.",
        "P-Served-User is removed unless the exit has `bgcf: true` (another network's BGCF, §5.6.2).",
        "An exit in another network reached through our IBCF gets `ibcf` (the IBCF's SIP URI with lr): the request then "
        "carries Route: <ibcf>, <exit>. The exit's `uri` must be one of the IBCF's `peers` (its `uri`).",
    ],
    "ibcf": [
        "The IBCF is a B2BUA (TS 24.229 §5.10.5): each call is two dialogs, one inside and one outside, with their own "
        "Call-ID, tags, Via, Contact and CSeq. No Via, Route, Record-Route or Contact of our network reaches a peer, and "
        "with rtpengine no media address either.",
        "`sip.listen` is the inside address, `outside.listen` the outside one; in a lab they may share a subnet. Both "
        "listen on UDP and TCP. `ims.trusted` lists the BGCFs (and E-CSCFs) that send calls out; requests over TCP come "
        "from the sender's host address.",
        "Calls out: the BGCF sends Route: <ibcf>, <peer uri;lr>. Exactly one Route must be left after our own, and it "
        "must be a peer's `uri` (a missing port counts as 5060, or 5061 for sips and TLS); otherwise 404. With `tel_to_sip` a tel: Request-URI becomes "
        "`sip:+number@<peer host>;user=phone`. With `auth` the IBCF answers the peer's 401/407 once (MD5 or SHA-256).",
        "Calls in: a peer is known by the source address of its requests (`addresses`); anything else on the outside gets "
        "403. Requests with `orig` in the Route get 403 (§5.10.3.2). The I-CSCFs of `inbound.icscf` are tried in order; "
        "no response within `inbound.target_timeout`, a transport error, 408, 500, 503 or 504 tries the next.",
        "A SIP trunk sends the dialled number to its peer's address: from an untrusted peer, a Request-URI "
        "`sip:+number@<IBCF address>` enters as `tel:+number`, as phones register it (the S-CSCF knows no user at the "
        "IBCF's address and would answer 480). A number without + is taken as global only when it has exactly the "
        "peer's `add_plus_digits` digits (e.g. 11 for 1NXXNXXXXXX); any other user part at the IBCF's address gets 404. "
        "Request-URIs at other hosts cross unchanged. Local policy: TS 24.229 names no translation here.",
        "Emergency calls (urn:service:sos...) from a peer get 403 unless the peer has `emergency: true`; they then go to "
        "`inbound.ecscf` in order. A carrier routes its own subscribers' emergency calls: leave it false.",
        "With `trusted: false` (the usual case for a carrier), P-Asserted-Identity, P-Charging-Vector, "
        "P-Charging-Function-Addresses, P-Access-Network-Info, P-Served-User and the other trust-domain header fields of "
        "§4.4 are removed both ways; History-Info too toward the peer. Privacy: id, user and header requests are "
        "carried out toward an untrusted peer (RFC 3323). `remove_headers` removes more, both ways.",
        "`accept_identity: true` keeps the P-Asserted-Identity an untrusted peer sends, number and name, at most one SIP and "
        "one tel URI; the rest is still removed (TS 24.229 §5.10.6.2, local policy). Phones may show a caller's name only "
        "from there, not from From. The peer can then show any number as the caller, so set it only for a peer you rely "
        "on, such as your own PBX. A caller's Privacy `id` is kept, and the P-CSCF withholds the identity from the phone. "
        "Off when left out; refused with `trusted: true` (not needed) and with `subscribe: true` (the peer could read a "
        "user's registration state by claiming their number).",
        "`from_as_identity: true` is for a peer that sends the caller only in From: a new request that has no "
        "P-Asserted-Identity after the screening gets a copy of From, number and name (TS 24.229 §5.10.6.2, local policy). "
        "One the peer sent is used instead when `accept_identity` is on too; with both on, From only fills the gap. Only a "
        "number with + is copied, or one of exactly `add_plus_digits` digits, which gets the +; an anonymous or "
        "unavailable caller is not. From can hold anything, so set it only for a peer that checks it. Off when left out; "
        "refused with `trusted: true` and `subscribe: true`.",
        "With `rtpengine.enabled` every call's media goes through rtpengine (the TrGW). A peer's `codecs` are added to "
        "offers sent to it, `rtpengine.codecs` to offers sent inside; a call is transcoded only when the answer has none "
        "of the codecs first offered (§6.7.1.3, annex T.2).",
        "A peer's `srtp` sets encrypted media toward it, with SDES keys (RFC 4568); media always goes through "
        "rtpengine. `pass`: what each side offers goes on, and end-to-end SRTP crosses unchanged (TS 24.229 §4.2B.2). "
        "`terminate`: always SRTP toward the peer and plain RTP inside; a plain offer from the peer gets 488. `osrtp`: "
        "offers to the peer carry keys on the plain profile (RFC 8643), so a peer that can use SRTP does, and one that "
        "cannot answers plain; the peer's SRTP or OSRTP offers are ended at rtpengine. `terminate` and `osrtp` are local "
        "policy, not a 3GPP procedure, for phones that do not do SRTP; they never use the NULL suites. DTLS-SRTP offers "
        "get 488.",
        "OPTIONS to the IBCF itself, or from a peer to the Contact we registered with it, are answered 200, for peers "
        "that check the link. REGISTER gets 403. "
        "Registration with a peer: for a SIP trunk outside the IMS that wants one, set `register: true` and a "
        "`registration` block (`aor`, optional `registrar`, `expires`, `refresh_before`, `retry`, `retry_max`). The IBCF "
        "sends a plain REGISTER (RFC 3261) from its outside address, with the AOR's user part in its Contact, answers "
        "the peer's challenges with the peer's `auth`, refreshes before expiry and retries failures with a growing wait. "
        "Not allowed for a trusted peer (TS 24.229 §5.10.5: inside the IMS nothing registers). While no registration is "
        "in place (never registered, or expired), calls to the peer get 503 so the BGCF tries its next exit; a failed "
        "refresh does not stop calls until the registration actually expires. Calls the peer sends to our registered "
        "Contact take the called number from To. The binding is removed when the IBCF stops. The Peers page shows "
        "registered or not registered, with the last failure; metric `ibcf_peer_registered`.",
        "Asterisk (PJSIP) as the peer: an INVITE from the IBCF carries the caller in From, not the user the IBCF "
        "registers as, so Asterisk finds no endpoint by From (\"No matching endpoint found\"). Give the endpoint "
        "`identify_by=username,auth_username` (the IBCF's answer to Asterisk's challenge then selects it) or add a "
        "`type=identify` section matching the IBCF's outside address.",
        "REFER (call transfer) and SUBSCRIBE (event subscriptions) cross only with peers that have `refer: true` or "
        "`subscribe: true`; otherwise they get 403, inside a call or on their own. A subscription is its own pair of "
        "dialogs, ended when the subscription ends (a NOTIFY with Subscription-State terminated, or no refresh before it "
        "expires). A Refer-To crosses as sent; the call IDs in a Replaces (and in Replaces or Target-Dialog header "
        "fields) are changed to the ones the other side knows, so an attended transfer across the border finds its call. "
        "A Refer-To naming an address inside our network is not hidden from the peer.",
        "The Peers page shows each peer's calls in and out, active calls and the last refusal; the Calls page lists the "
        "calls with both dialogs and has a Release button (BYE both ways, or 480 before the answer).",
    ],
    "lrf": [
        "Lab only. The LRF has no web UI or API: each request gives one log line (number masked); `log.level: debug` adds "
        "the coordinates. Its `log` section has no `recent`.",
        "`ims.trusted` lists the E-CSCFs; nothing else is answered. `routes` are SIP URIs with lr, given to the E-CSCF in "
        "order (q 1.0, 0.9, ...); up to 10 per service.",
        "`location.enabled` asks the GMLC (OMA MLP eme_lir, low delay as TS 23.271 §9.1.5A.1) by the number in P-Asserted-Identity. A call that "
        "already has a Geolocation header gets no second location unless `add_when_present` (RFC 6442 §4.1). With no "
        "number, no answer or an error from the GMLC, the PSAPs are still given, without location.",
        "The GMLC needs a client with `gmlc.client_id`, `gmlc.password` and `lcs_client_type: emergency_services`. Keep "
        "`gmlc.timeout` below the E-CSCF's `emergency.lrf.timeout`. The 300 with a location is large: use "
        "`;transport=tcp` in the E-CSCF's `emergency.lrf.uri`.",
    ],
}
for role in ["pcscf", "icscf", "scscf", "ecscf"]:
    title, intro = ROLE_INTRO[role]
    rows = parse_yaml(ex_file(role), role)
    rs = restart_set(role)
    specific = [r for r in rows if r["path"].split(".")[0] not in COMMON]
    story += [H(title, 0), P(intro)]
    story += [settings_table(specific, rs)]
    story += [H("Notes", 1)] + B(ROLE_NOTES[role])
    if role == "scscf":
        rows = parse_yaml(ex_file("bgcf"), "bgcf")
        story += [H("BGCF settings", 1), P("File `bgcf.yaml` (program `bgcf`). It has its own web UI and API (the "
                                           "example uses port 8084), like the CSCFs; the common sections are as in "
                                           "chapter 3, without `diameter`.")]
        story += [settings_table([r for r in rows if r["path"].split(".")[0] not in COMMON], restart_set("bgcf"))]
        story += [H("BGCF notes", 1)] + B(ROLE_NOTES["bgcf"])
        rows = parse_yaml(ex_file("ibcf"), "ibcf")
        story += [H("IBCF settings", 1), P("File `ibcf.yaml` (program `ibcf`). It has its own web UI and API (the "
                                           "example uses port 8085); the common sections are as in chapter 3, "
                                           "without `diameter`. `sip` is the inside interface; its limits apply to "
                                           "`outside` too.")]
        story += [settings_table([r for r in rows if r["path"].split(".")[0] not in COMMON], restart_set("ibcf"))]
        story += [H("IBCF notes", 1)] + B(ROLE_NOTES["ibcf"])
    if role == "ecscf":
        rows = parse_yaml(ex_file("lrf"), "lrf")
        story += [H("LRF settings", 1), P("File `lrf.yaml` (program `lrf`, lab only). The common sections are as in "
                                          "chapter 3, except `log`, which has only `level` and `file`.")]
        story += [settings_table([r for r in rows if r["path"].split(".")[0] not in COMMON], restart_set("lrf"))]
        story += [H("LRF notes", 1)] + B(ROLE_NOTES["lrf"])
    story += [PageBreak()]

# 8 Call flows ----------------------------------------------------------
story += [H("8  Call flows", 0)]
story += [P("The ladders show the main messages; 100 Trying, PRACK and most provisional responses are left out. Blue "
            "arrows are SIP, amber Diameter, dashed grey RTP, dotted grey rtpengine control. One P-CSCF and one S-CSCF "
            "serve both phones in these examples, as in a small deployment.")]

story += [H("8.1  Registration (IMS AKA)", 1)]
story += [ladder("Initial registration, no application server",
                 ["Phone", "P-CSCF", "I-CSCF", "HSS", "S-CSCF"], [
                     ("Phone", "P-CSCF", "REGISTER (Security-Client)", "sip"),
                     ("P-CSCF", "I-CSCF", "REGISTER + Path", "sip"),
                     ("I-CSCF", "HSS", "UAR", "dia"),
                     ("HSS", "I-CSCF", "UAA (capabilities)", "dia"),
                     ("I-CSCF", "S-CSCF", "REGISTER", "sip"),
                     ("S-CSCF", "HSS", "MAR", "dia"),
                     ("HSS", "S-CSCF", "MAA (AKA vector)", "dia"),
                     ("S-CSCF", "I-CSCF", "401 (RAND, AUTN, CK, IK)", "sip"),
                     ("I-CSCF", "P-CSCF", "401", "sip"),
                     ("note", "P-CSCF", "keeps CK/IK, sets up the IPsec SAs"),
                     ("P-CSCF", "Phone", "401 (Security-Server)", "sip"),
                     ("Phone", "P-CSCF", "REGISTER over IPsec (RES)", "sip"),
                     ("P-CSCF", "I-CSCF", "REGISTER", "sip"),
                     ("I-CSCF", "HSS", "UAR", "dia"),
                     ("HSS", "I-CSCF", "UAA (S-CSCF name)", "dia"),
                     ("I-CSCF", "S-CSCF", "REGISTER", "sip"),
                     ("S-CSCF", "HSS", "SAR (REGISTRATION)", "dia"),
                     ("HSS", "S-CSCF", "SAA (profile, iFCs)", "dia"),
                     ("S-CSCF", "I-CSCF", "200 (Service-Route)", "sip"),
                     ("I-CSCF", "P-CSCF", "200", "sip"),
                     ("P-CSCF", "Phone", "200 OK", "sip"),
                     ("Phone", "P-CSCF", "SUBSCRIBE (reg)", "sip"),
                     ("P-CSCF", "S-CSCF", "SUBSCRIBE (reg), along Service-Route", "sip"),
                     ("S-CSCF", "P-CSCF", "200, then NOTIFY", "sip"),
                     ("P-CSCF", "Phone", "NOTIFY (active)", "sip"),
                 ], "The first REGISTER is unprotected and offers the phone's IPsec suites. The I-CSCF uses the UAA "
                    "capabilities to choose from `ims.scscf`. The 401 carries CK and IK from the S-CSCF; the P-CSCF removes "
                    "them before passing the 401 to the phone. Everything after the 401 runs over IPsec. With "
                    "`rx.registration` (or `n5.registration`) on, the P-CSCF then opens a session with the PCRF (or PCF) "
                    "to hear if the phone's signalling bearer is lost. The P-CSCF also subscribes to the reg event.")]
story += [ladder("After the 200 OK, with a TAS (third-party registration)",
                 ["Phone", "P-CSCF", "S-CSCF", "TAS", "SMSC"], [
                     ("note", "S-CSCF", "iFCs for REGISTER match"),
                     ("S-CSCF", "TAS", "REGISTER (third-party)", "sip"),
                     ("TAS", "S-CSCF", "200 OK", "sip"),
                     ("S-CSCF", "SMSC", "REGISTER (third-party)", "sip"),
                     ("SMSC", "S-CSCF", "200 OK", "sip"),
                     ("note", "S-CSCF", "a failure with SESSION_TERMINATED deregisters"),
                 ], "For each iFC whose trigger matches the REGISTER (Method REGISTER, optionally narrowed by "
                    "RegistrationType), the S-CSCF sends a third-party REGISTER to its application server. The body "
                    "carries the iFC's ServiceInfo and, with IncludeRegisterRequest/Response, the phone's REGISTER and our "
                    "200 (TS 24.229 §5.4.1.7). With `isc.trust_domain: true` they also carry P-Access-Network-Info and "
                    "P-Visited-Network-ID. If the AS fails and the iFC's DefaultHandling is SESSION_TERMINATED, the user "
                    "is deregistered.")]

story += [ladder_h(H("8.2  Call between two of our phones, no TAS", 1), "Phone A calls phone B; no iFC matches",
                 ["Phone A", "P-CSCF", "rtpengine", "S-CSCF", "I-CSCF", "HSS", "Phone B"], [
                     ("Phone A", "P-CSCF", "INVITE (SDP offer)", "sip"),
                     ("P-CSCF", "rtpengine", "offer", "ctl"),
                     ("P-CSCF", "S-CSCF", "INVITE, Route: Service-Route", "sip"),
                     ("note", "S-CSCF", "originating: no iFC; B is in a home domain"),
                     ("S-CSCF", "I-CSCF", "INVITE (to B)", "sip"),
                     ("I-CSCF", "HSS", "LIR", "dia"),
                     ("HSS", "I-CSCF", "LIA (S-CSCF name)", "dia"),
                     ("I-CSCF", "S-CSCF", "INVITE", "sip"),
                     ("note", "S-CSCF", "terminating: no iFC; to B's contact via Path"),
                     ("S-CSCF", "P-CSCF", "INVITE", "sip"),
                     ("P-CSCF", "rtpengine", "offer", "ctl"),
                     ("P-CSCF", "Phone B", "INVITE over B's IPsec", "sip"),
                     ("Phone B", "P-CSCF", "200 OK (SDP answer)", "sip"),
                     ("P-CSCF", "rtpengine", "answer", "ctl"),
                     ("note", "P-CSCF", "Rx AAR to the PCRF for each side"),
                     ("P-CSCF", "S-CSCF", "200 (back the Via path)", "sip"),
                     ("S-CSCF", "P-CSCF", "200", "sip"),
                     ("P-CSCF", "Phone A", "200 OK", "sip"),
                     ("Phone A", "P-CSCF", "ACK", "sip"),
                     ("P-CSCF", "Phone B", "ACK (via S-CSCF)", "sip"),
                     ("Phone A", "rtpengine", "RTP", "media"),
                     ("rtpengine", "Phone B", "RTP", "media"),
                 ], "The 200 travels back through every hop of the INVITE's Via path, I-CSCF included; it is drawn "
                    "shortened. The I-CSCF does not record-route, so ACK, re-INVITE and BYE go P-CSCF, S-CSCF (twice: "
                    "terminating then originating leg), P-CSCF. The P-CSCF sends the Rx AA-Request when the SDP answer "
                    "arrives; the PCRF has the PGW add a QCI 1 bearer. For a phone on 5G the same happens over N5. The "
                    "S-CSCF lists this call twice on its Calls page: Out for A, In for B.")]

story += [H("8.3  Call between two of our phones, with a TAS", 1)]
story += [P("With an originating and a terminating iFC for INVITE pointing at the TAS (examples 1 and 2 in chapter 9), "
            "the S-CSCF sends the call to the TAS on each side. How the request comes back depends on the TAS:")]
story += B(["A TAS acting as a proxy, or as a B2BUA that keeps the Route it was given, sends the INVITE back to the "
            "S-CSCF with the original dialog identifier (`odi`) in the Route. The S-CSCF continues with the next iFC, "
            "then routes normally (TS 24.229 §5.4.3.2, §5.4.3.4).",
            "An Asterisk TAS set up as a B2BUA, as in our lab, starts a new call for B. To stop the terminating iFC from "
            "sending that new call to the TAS again, the terminating iFC excludes requests that carry the header the TAS "
            "adds (`X-TAS-Processed` in example 2)."])
story += [ladder("Phone A calls phone B through the TAS (B2BUA starting a new call)",
                 ["Phone A", "P-CSCF", "S-CSCF", "TAS", "I-CSCF", "HSS", "Phone B"], [
                     ("Phone A", "P-CSCF", "INVITE", "sip"),
                     ("P-CSCF", "S-CSCF", "INVITE", "sip"),
                     ("note", "S-CSCF", "orig iFC: INVITE, session case 0"),
                     ("note", "S-CSCF", "Route: TAS, S-CSCF;orig;odi=..."),
                     ("S-CSCF", "TAS", "INVITE", "sip"),
                     ("note", "TAS", "B2BUA: new call, X-TAS-Processed"),
                     ("TAS", "I-CSCF", "new INVITE", "sip"),
                     ("I-CSCF", "HSS", "LIR", "dia"),
                     ("HSS", "I-CSCF", "LIA", "dia"),
                     ("I-CSCF", "S-CSCF", "INVITE", "sip"),
                     ("note", "S-CSCF", "term iFC skipped: header present"),
                     ("S-CSCF", "P-CSCF", "INVITE", "sip"),
                     ("P-CSCF", "Phone B", "INVITE", "sip"),
                     ("Phone B", "P-CSCF", "200 OK", "sip"),
                     ("P-CSCF", "S-CSCF", "200", "sip"),
                     ("S-CSCF", "TAS", "200 (via I-CSCF)", "sip"),
                     ("TAS", "S-CSCF", "200 (A's call)", "sip"),
                     ("S-CSCF", "P-CSCF", "200", "sip"),
                     ("P-CSCF", "Phone A", "200 OK", "sip"),
                 ], "The S-CSCF sends the INVITE to the TAS with two Route entries: the TAS, then itself with `orig` "
                    "and an `odi` token, and adds P-Served-User (with `sescase=orig;regstate=reg` when "
                    "`isc.served_user_params` is on) and its own Record-Route (`isc.record_route`). If the TAS sends no "
                    "response within `isc.as_response_timeout`, the iFC's DefaultHandling decides: SESSION_CONTINUED goes "
                    "on with the next iFC or normal routing, SESSION_TERMINATED ends the call. The TAS sends its new INVITE "
                    "to the I-CSCF, as any call to one of our users; check your TAS's configuration for where it sends "
                    "new calls. On the S-CSCF Calls page this call shows "
                    "as Out for A (the leg to the TAS) and In for B.")]

story += [ladder_h(H("8.4  Call to an outside number", 1), "Without a TAS",
                 ["Phone A", "P-CSCF", "S-CSCF", "BGCF / trunk"], [
                     ("Phone A", "P-CSCF", "INVITE tel:+15550123456", "sip"),
                     ("P-CSCF", "S-CSCF", "INVITE (Service-Route)", "sip"),
                     ("note", "S-CSCF", "no iFC; static rules, ENUM, then default_route"),
                     ("S-CSCF", "BGCF / trunk", "INVITE (no P-Access-Network-Info)", "sip"),
                     ("BGCF / trunk", "S-CSCF", "183 / 200 (SDP)", "sip"),
                     ("S-CSCF", "P-CSCF", "200", "sip"),
                     ("note", "P-CSCF", "rtpengine answer, Rx AAR"),
                     ("P-CSCF", "Phone A", "200 OK", "sip"),
                     ("Phone A", "BGCF / trunk", "RTP through rtpengine", "media"),
                 ], "Routing order (`routing` in scscf.yaml): local number analysis if on, static rules (first match "
                    "wins; `uri` rewrites the Request-URI, `route` sets the next hop), ENUM if on, then `default_route` "
                    "with the Request-URI unchanged. With no `default_route` the call gets 404. Leaving our network, the "
                    "S-CSCF removes P-Access-Network-Info and access-network-charging-info. Phones that dial 10 or 11 "
                    "digits need a TAS or the `local_number_analysis` lab quirk to become E.164.")]
story += [ladder("With a TAS",
                 ["Phone A", "P-CSCF", "S-CSCF", "TAS", "BGCF / trunk"], [
                     ("Phone A", "P-CSCF", "INVITE 5550123456", "sip"),
                     ("P-CSCF", "S-CSCF", "INVITE", "sip"),
                     ("note", "S-CSCF", "orig iFC: INVITE, session case 0"),
                     ("S-CSCF", "TAS", "INVITE", "sip"),
                     ("note", "TAS", "dial plan: adds +1"),
                     ("TAS", "S-CSCF", "INVITE (E.164)", "sip"),
                     ("note", "S-CSCF", "back with the odi Route"),
                     ("note", "S-CSCF", "next iFC, then routing"),
                     ("S-CSCF", "BGCF / trunk", "INVITE", "sip"),
                     ("BGCF / trunk", "S-CSCF", "200", "sip"),
                     ("S-CSCF", "TAS", "200", "sip"),
                     ("TAS", "S-CSCF", "200", "sip"),
                     ("S-CSCF", "P-CSCF", "200", "sip"),
                     ("P-CSCF", "Phone A", "200 OK", "sip"),
                 ], "The TAS turns the dialled number into E.164 and sends the call back with the `odi` Route, so the "
                    "S-CSCF goes on with the next iFC and then routes the new number as in the previous example "
                    "(TS 24.229 §5.4.3.2 step 3). On the terminating side, by contrast, a changed Request-URI ends iFC "
                    "checking (§5.4.3.3 step 3). A TAS may instead "
                    "place the outside call itself, straight to the trunk; then the S-CSCF only sees the leg to the TAS.")]
story += [ladder("Through the BGCF (default_route), first exit not answering",
                 ["S-CSCF", "BGCF", "MGCF", "Trunk"], [
                     ("S-CSCF", "BGCF", "INVITE tel:+15550123456", "sip"),
                     ("note", "BGCF", "route ^\\+1555: MGCF, then trunk"),
                     ("BGCF", "MGCF", "INVITE (Route: MGCF)", "sip"),
                     ("note", "BGCF", "no response within target_timeout"),
                     ("BGCF", "Trunk", "INVITE (Route: trunk)", "sip"),
                     ("Trunk", "BGCF", "180 / 200", "sip"),
                     ("BGCF", "S-CSCF", "180 / 200", "sip"),
                     ("S-CSCF", "Trunk", "ACK, BYE (BGCF not in the dialog)", "sip"),
                 ], "TS 23.228 §4.6.4, TS 24.229 §5.6.2. The BGCF matches the number against its routes, first match "
                    "wins, and tries that route's exits in order with the Request-URI unchanged. It does not "
                    "Record-Route, so later requests of the call go straight between the S-CSCF and the exit. If the "
                    "exit given up answers after all, it gets the call and the exit tried since is cancelled. Tested end "
                    "to end with the real P-CSCF, I-CSCF, S-CSCF and BGCF and fake exits; calls out tested in a lab, "
                    "failover between exits not yet.")]
story += [ladder("To a carrier through the IBCF",
                 ["S-CSCF", "BGCF", "IBCF", "rtpengine", "Carrier"], [
                     ("S-CSCF", "BGCF", "INVITE tel:+15550123456", "sip"),
                     ("note", "BGCF", "exit: carrier1, ibcf"),
                     ("BGCF", "IBCF", "INVITE (Route: IBCF, peer)", "sip"),
                     ("note", "IBCF", "peer carrier1; screening"),
                     ("IBCF", "rtpengine", "offer", "ctl"),
                     ("IBCF", "Carrier", "INVITE sip:+1555...;user=phone (new dialog)", "sip"),
                     ("Carrier", "IBCF", "180 / 200 (SDP)", "sip"),
                     ("IBCF", "rtpengine", "answer", "ctl"),
                     ("IBCF", "S-CSCF", "180 / 200 (SDP: rtpengine)", "sip"),
                     ("S-CSCF", "IBCF", "ACK", "sip"),
                     ("IBCF", "Carrier", "ACK", "sip"),
                     ("rtpengine", "Carrier", "RTP", "media"),
                 ], "TS 24.229 §5.10.2, §5.10.5. The IBCF answers the inside dialog itself and starts a new one to the "
                    "carrier from `outside.listen`: own Call-ID, tags, Via and Contact, no Route or Record-Route. The "
                    "carrier sees only the IBCF and rtpengine. The IBCF ends the inside dialog (its Contact), so the S-CSCF sends the "
                    "ACK and BYE to it; the BGCF is not in the call. Tested end to end with the real P-CSCF, I-CSCF, "
                    "S-CSCF, BGCF, IBCF and rtpengine and a fake carrier; in a lab with an Asterisk server as the peer, "
                    "without rtpengine at the IBCF.")]
story += [ladder("From a carrier through the IBCF",
                 ["Carrier", "IBCF", "I-CSCF", "S-CSCF", "P-CSCF"], [
                     ("Carrier", "IBCF", "INVITE sip:+1555...;user=phone", "sip"),
                     ("note", "IBCF", "peer by source address; screening"),
                     ("IBCF", "I-CSCF", "INVITE (Route: first I-CSCF)", "sip"),
                     ("note", "I-CSCF", "LIR to the HSS"),
                     ("I-CSCF", "S-CSCF", "INVITE", "sip"),
                     ("S-CSCF", "P-CSCF", "INVITE (to the phone)", "sip"),
                     ("P-CSCF", "IBCF", "180 / 200 (back the same way)", "sip"),
                     ("IBCF", "Carrier", "180 / 200 (SDP: rtpengine)", "sip"),
                 ], "TS 24.229 §5.10.3. A request from an address of no peer gets 403, and so does an emergency call "
                    "from a peer without `emergency: true`. The I-CSCFs in `inbound.icscf` are tried in order. From an "
                    "untrusted peer, P-Asserted-Identity, charging and the other trust-domain headers are removed.")]

story += [ladder_h(H("8.5  Emergency call", 1), "911 with a failover from a SIP PSAP to a phone number",
                 ["Phone", "P-CSCF", "E-CSCF", "PSAP", "BGCF"], [
                     ("Phone", "P-CSCF", "INVITE urn:service:sos", "sip"),
                     ("note", "P-CSCF", "emergency: straight to the E-CSCF"),
                     ("P-CSCF", "E-CSCF", "INVITE", "sip"),
                     ("note", "E-CSCF", "route for urn:service:sos, first target"),
                     ("E-CSCF", "PSAP", "INVITE (URN)", "sip"),
                     ("note", "E-CSCF", "no response within psap_timeout"),
                     ("E-CSCF", "BGCF", "INVITE tel:+15550100911", "sip"),
                     ("BGCF", "E-CSCF", "200 OK", "sip"),
                     ("E-CSCF", "P-CSCF", "200 (PAI 911)", "sip"),
                     ("P-CSCF", "Phone", "200 OK", "sip"),
                 ], "Emergency calls skip the I-CSCF and S-CSCF. The P-CSCF recognises the URN or a number in "
                    "`emergency.numbers`; with `emergency.enabled: false` it answers 380 so the phone tries another way. "
                    "The E-CSCF tries targets in order, follows up to `max_redirects` 3xx answers, puts "
                    "`answer_number` in the caller ID towards the phone and, with `additional_data` on, adds two "
                    "Call-Info links to RFC 7852 data. Location (cell ID, PIDF-LO) is passed on. Bearer and media are "
                    "handled as for any call (`emergency.rx_no_answer` decides when the PCRF does not answer). Tested end "
                    "to end with fakes; not yet in a lab.")]
story += [ladder("911 through the LRF (emergency.lrf on)",
                 ["P-CSCF", "E-CSCF", "LRF", "GMLC", "PSAP"], [
                     ("P-CSCF", "E-CSCF", "INVITE urn:service:sos", "sip"),
                     ("E-CSCF", "LRF", "INVITE (Route: LRF)", "sip"),
                     ("LRF", "GMLC", "eme_lir (MSISDN)", "http"),
                     ("GMLC", "LRF", "eme_lia (circle)", "http"),
                     ("LRF", "E-CSCF", "300 (PSAP, location)", "sip"),
                     ("E-CSCF", "PSAP", "INVITE + PIDF-LO", "sip"),
                     ("PSAP", "E-CSCF", "200 OK", "sip"),
                     ("E-CSCF", "P-CSCF", "200 (PAI 911)", "sip"),
                 ], "TS 24.229 §5.11.3 and §5.12.2. The LRF asks the GMLC (OMA MLP) where the phone is and answers 300: the "
                    "PSAP in Contact, with the location by value as header fields of that URI (Geolocation, "
                    "Geolocation-Routing, the new multipart body). The E-CSCF puts the PSAP on top of the Route list and "
                    "applies the location. No 3xx within `emergency.lrf.timeout`, or any other answer: the E-CSCF's own "
                    "routes. Lab only; tested end to end with a fake GMLC and PSAP.")]
story += [PageBreak()]

# 9 iFC --------------------------------------------------------------
story += [H("9  Initial filter criteria (iFC)", 0)]
story += [P("iFCs live in the user's service profile in the HSS. The S-CSCF receives them in the SAA at registration (and "
            "in a PPR when they change) and checks every initial request of the user against them, by Priority, lowest "
            "number first (TS 29.228 Annex B, C, F). The first iFC whose trigger matches sends the request to its "
            "application server; when the request comes back, checking continues with the next iFC.")]
story += [H("What the S-CSCF supports", 1)]
story += [simple_table(["Element", "Support"], [
    ["Priority", "Required and unique within a service profile; two iFCs with one priority make the profile unusable."],
    ["TriggerPoint", "Optional; without it the iFC always matches. ConditionTypeCNF 1: groups are ANDed, the SPTs in a "
                     "group ORed. 0 (DNF): groups ORed, SPTs in a group ANDed. An SPT may be in several groups."],
    ["SPT: Method", "Exact, case-sensitive. For REGISTER, Extension/RegistrationType narrows it: 0 initial, "
                    "1 re-registration, 2 de-registration."],
    ["SPT: SessionCase", "0 originating, 1 terminating (registered user), 2 terminating unregistered: a call to a user "
                         "who is not registered fetches the profile (SAR UNREGISTERED_USER, kept for "
                         "registration.unregistered_keep) and runs these; with none taking the call, 480. 4 originating "
                         "after diversion: a call an AS forwarded (new Request-URI) runs the forwarding user's "
                         "ORIGINATING_CDIV filters, with P-Served-User ;orig-cdiv, when one matches; otherwise it is routed "
                         "on. 3 (originating unregistered) is not used."],
    ["SPT: SIPHeader", "Header: a regular expression on the header name. Content: optional, on each value (each item of "
                       "a comma-separated list); without Content, the header's presence matches."],
    ["SPT: RequestURI", "Matched against the host[:port] of a SIP URI, or the number of a tel URI (Annex F), not the "
                        "user part of a SIP URI."],
    ["SPT: SessionDescription", "Line (e.g. m) and optional Content, on each line of an application/sdp body. SDP inside "
                                "a multipart body is not looked at."],
    ["ConditionNegated", "1 inverts that SPT."],
    ["ApplicationServer", "ServerName (SIP URI), DefaultHandling (0 SESSION_CONTINUED, 1 SESSION_TERMINATED), "
                          "ServiceInfo, IncludeRegisterRequest, IncludeRegisterResponse."],
    ["ProfilePartIndicator", "0 (REGISTERED): used while the user is registered. 1 (UNREGISTERED): used while not. "
                             "Absent: both (TS 29.228 Annex B)."],
], [1.6 * inch, FW - 1.6 * inch], mono_first=True)]
story += [P("Expressions are POSIX extended regular expressions and match anywhere in the text: anchor them with ^ and $. "
            "A profile with an expression that does not compile is rejected rather than half used.")]
story += [H("S-CSCF settings that act on iFCs", 1)]
story += B(["`isc.as_response_timeout`: no response at all (not even 100 Trying) from the AS in this time → "
            "DefaultHandling applies.",
            "`isc.record_route`: the S-CSCF stays in dialogs through an AS, so it can release them and see the BYE.",
            "`isc.served_user_params`: adds `sescase` and `regstate` to P-Served-User, so the AS can tell the "
            "originating side from the terminating side (RFC 5502).",
            "`isc.trust_domain`: third-party REGISTERs carry P-Access-Network-Info and P-Visited-Network-ID."])

IFC = [
    ("Example 1: originating calls to the TAS",
     "Every INVITE a registered user sends goes to the TAS first. If the TAS does not answer, the call goes on without "
     "it (DefaultHandling 0).",
     """<InitialFilterCriteria>
  <Priority>10</Priority>
  <TriggerPoint>
    <ConditionTypeCNF>1</ConditionTypeCNF>
    <SPT><Group>0</Group><Method>INVITE</Method></SPT>
    <SPT><Group>1</Group><SessionCase>0</SessionCase></SPT>
  </TriggerPoint>
  <ApplicationServer>
    <ServerName>sip:tas.ims.example.net:5060</ServerName>
    <DefaultHandling>0</DefaultHandling>
  </ApplicationServer>
</InitialFilterCriteria>"""),
    ("Example 2: terminating calls to the TAS, without a loop",
     "Calls to the user go to the TAS, except those the TAS itself started (they carry X-TAS-Processed). Group 2 is a "
     "negated SPT: the header must be absent. Use the header your TAS actually adds.",
     """<InitialFilterCriteria>
  <Priority>30</Priority>
  <TriggerPoint>
    <ConditionTypeCNF>1</ConditionTypeCNF>
    <SPT><Group>0</Group><Method>INVITE</Method></SPT>
    <SPT><Group>1</Group><SessionCase>1</SessionCase></SPT>
    <SPT><ConditionNegated>1</ConditionNegated><Group>2</Group>
      <SIPHeader><Header>X-TAS-Processed</Header></SIPHeader></SPT>
  </TriggerPoint>
  <ApplicationServer>
    <ServerName>sip:tas.ims.example.net:5060</ServerName>
    <DefaultHandling>0</DefaultHandling>
  </ApplicationServer>
</InitialFilterCriteria>"""),
    ("Example 3: third-party registration to the TAS",
     "The TAS hears about initial registrations, re-registrations and de-registrations, with the phone's REGISTER and "
     "our 200 in the body. If the TAS fails, the user is deregistered (DefaultHandling 1).",
     """<InitialFilterCriteria>
  <Priority>5</Priority>
  <TriggerPoint>
    <ConditionTypeCNF>0</ConditionTypeCNF>
    <SPT><Group>0</Group><Method>REGISTER</Method>
      <Extension><RegistrationType>0</RegistrationType>
        <RegistrationType>1</RegistrationType>
        <RegistrationType>2</RegistrationType></Extension></SPT>
  </TriggerPoint>
  <ApplicationServer>
    <ServerName>sip:tas.ims.example.net:5060</ServerName>
    <DefaultHandling>1</DefaultHandling>
    <ServiceInfo>vectorcore-tas</ServiceInfo>
    <Extension><IncludeRegisterRequest/><IncludeRegisterResponse/></Extension>
  </ApplicationServer>
</InitialFilterCriteria>"""),
    ("Example 4: SMS over IP to the SMSC",
     "MESSAGE requests carrying an SMS (Content-Type application/vnd.3gpp.sms), sent or received by the user, go to the "
     "SMSC. Group 1 ORs the two session cases.",
     """<InitialFilterCriteria>
  <Priority>20</Priority>
  <TriggerPoint>
    <ConditionTypeCNF>1</ConditionTypeCNF>
    <SPT><Group>0</Group><Method>MESSAGE</Method></SPT>
    <SPT><Group>1</Group><SessionCase>0</SessionCase></SPT>
    <SPT><Group>1</Group><SessionCase>1</SessionCase></SPT>
    <SPT><Group>2</Group><SIPHeader><Header>Content-Type</Header>
      <Content>application/vnd\\.3gpp\\.sms</Content></SIPHeader></SPT>
  </TriggerPoint>
  <ApplicationServer>
    <ServerName>sip:smsc.ims.example.net:5060</ServerName>
    <DefaultHandling>0</DefaultHandling>
  </ApplicationServer>
</InitialFilterCriteria>"""),
    ("Example 5: calls to the voicemail number",
     "Calls the user makes to tel:+15550100999 go to the voicemail server. RequestURI is matched against the number of a "
     "tel URI; for a SIP URI it would see only the host. If the voicemail server is down, the call is refused.",
     """<InitialFilterCriteria>
  <Priority>8</Priority>
  <TriggerPoint>
    <ConditionTypeCNF>1</ConditionTypeCNF>
    <SPT><Group>0</Group><Method>INVITE</Method></SPT>
    <SPT><Group>1</Group><SessionCase>0</SessionCase></SPT>
    <SPT><Group>2</Group><RequestURI>^\\+15550100999$</RequestURI></SPT>
  </TriggerPoint>
  <ApplicationServer>
    <ServerName>sip:vm.ims.example.net:5060</ServerName>
    <DefaultHandling>1</DefaultHandling>
  </ApplicationServer>
</InitialFilterCriteria>"""),
    ("Example 6: video calls to a video application server (DNF)",
     "DNF form: the single group ANDs its SPTs, so this matches an originating INVITE whose SDP has a video media line.",
     """<InitialFilterCriteria>
  <Priority>15</Priority>
  <TriggerPoint>
    <ConditionTypeCNF>0</ConditionTypeCNF>
    <SPT><Group>0</Group><Method>INVITE</Method></SPT>
    <SPT><Group>0</Group><SessionCase>0</SessionCase></SPT>
    <SPT><Group>0</Group><SessionDescription><Line>m</Line>
      <Content>^video</Content></SessionDescription></SPT>
  </TriggerPoint>
  <ApplicationServer>
    <ServerName>sip:video-as.ims.example.net:5060</ServerName>
    <DefaultHandling>0</DefaultHandling>
  </ApplicationServer>
</InitialFilterCriteria>"""),
]
story += [H("Examples", 1)]
story += [P("Each example is one InitialFilterCriteria element inside a ServiceProfile of the IMSSubscription "
            "document (TS 29.228 Annex E). Names are examples; priorities are chosen so that all six can live in one "
            "profile.")]
for title, text, xml in IFC:
    story += [KeepTogether([Paragraph(esc(title), st["h3"]), P(text), Preformatted(xml, st["code"])])]
story += [KeepTogether([H("A whole profile", 1),
                       P("For reference, the surrounding document with one public identity and example 1:"),
                       Preformatted("""<?xml version="1.0" encoding="UTF-8"?>
<IMSSubscription>
  <PrivateID>001010000000001@ims.example.net</PrivateID>
  <ServiceProfile>
    <PublicIdentity><Identity>sip:+15550100001@ims.example.net</Identity></PublicIdentity>
    <PublicIdentity><Identity>tel:+15550100001</Identity></PublicIdentity>
    <InitialFilterCriteria>
      ... example 1 ...
    </InitialFilterCriteria>
  </ServiceProfile>
</IMSSubscription>""", st["code"])])]
story += [H("Checking iFCs", 1)]
story += B(["On the S-CSCF web UI's Users page, click a user: the window that opens lists the application servers of "
            "its iFCs by priority, and what happens to a call when each fails.",
            "The log shows `sent to application server` with the server, served user and case for each request sent by "
            "an iFC, and warnings when an AS fails and DefaultHandling applies.",
            "Avoid loops: an AS that sends a request back for the same user and session case will match the same iFCs "
            "again unless the request carries the `odi` Route or something the trigger excludes (example 2)."])
story += [PageBreak()]

# Appendix -------------------------------------------------------------
story += [H("Appendix: example config files", 0)]
story += [P("The example files as shipped in `config/`. Copy one, replace every address and name, and adjust the timers.")]
for role, name in [("pcscf", "P-CSCF"), ("icscf", "I-CSCF"), ("scscf", "S-CSCF"), ("bgcf", "BGCF"), ("ibcf", "IBCF"),
                   ("ecscf", "E-CSCF"),
                   ("lrf", "LRF")]:
    story += [H(f"{name}: config/{role}.example.yaml", 1)]
    lines = ex_file(role).read_text().splitlines()
    for k in range(0, len(lines), 40):
        story += [Preformatted("\n".join(lines[k:k + 40]), st["code"] if k == 0 else st["codecont"],
                               maxLineLength=118, newLineChars="  ")]

doc = Doc(str(OUT))
doc.multiBuild(story)
print("wrote", OUT)
