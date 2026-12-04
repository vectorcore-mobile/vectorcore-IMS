#!/usr/bin/env python3
"""Write an anonymised, SIP-only copy of a capture.

    python3 -I tools/anonymize_pcap.py in.pcap out.pcap [OLD=NEW ...] [ng=PORT]

OLD=NEW replaces an address prefix, for example 10.1.2.=198.18.2. ; every other
address gets a random one. ng=PORT also keeps rtpengine control messages
(bencode over UDP to or from that port), with every string scrubbed like SIP.

Keeps only SIP over UDP and TCP on IPv4. Each SIP message becomes one packet,
so nothing can hide across a TCP segment boundary. All other packets (Diameter,
ESP, media, SSH) are dropped. Reads pcap with Linux cooked headers (v1, v2); convert pcapng first:
`tshark -r - -F pcap -w out.pcap < in.pcapng`.
Numbers are replaced with a secret that is thrown away afterwards.
"""
import hashlib, hmac, os, re, struct, sys

KEY = os.urandom(32)
NETS = []  # (old prefix, new prefix)
NG = set()  # rtpengine control ports
START = re.compile(rb'(?:[A-Z]+ [^\r\n ]+ SIP/2\.0|SIP/2\.0 \d{3} [^\r\n]*)\r\n')


def digest(b, n, alphabet):
    out, i = b'', 0
    while len(out) < n:
        out += bytes(alphabet[x % len(alphabet)] for x in hmac.new(KEY, bytes([i]) + b, hashlib.sha256).digest())
        i += 1
    return out[:n]


def digits(m):
    # The same last 7 digits give the same result, so +1xxx and xxx forms match.
    s = m.group()
    return b'0' * (len(s) - 7) + digest(s[-7:], 7, b'0123456789')


def ip_bytes(ip):
    a = ip.split(b'.')
    for old, new in NETS:
        if ip.startswith(old):
            return new + ip[len(old):]
    if not ip.startswith((b'127.', b'0.0.0.0', b'255.')):
        a = [b'198', b'19'] + [str(x).encode() for x in hmac.new(KEY, ip, hashlib.sha256).digest()[:2]]
    return b'.'.join(a)


def scrub(t):
    hexes = b'0123456789abcdef'
    t = re.sub(rb'(?i)((?:nonce|response|ck|ik|auts|cnonce|opaque)=")([^"]*)', lambda m: m[1] + digest(m[2], len(m[2]), hexes), t)
    t = re.sub(rb'(?i)(icid-value="?)([^;"\s]+)', lambda m: m[1] + digest(m[2], len(m[2]), hexes), t)
    t = re.sub(rb'(?i)(utran-cell-id-3gpp="?)([0-9a-f]+)', lambda m: m[1] + digest(m[2], len(m[2]), hexes), t)
    t = re.sub(rb'(?i)(imei:)([\d-]+)', lambda m: m[1] + re.sub(rb'\d', b'0', m[2]), t)
    t = re.sub(rb'(?i)mnc\d{3}\.mcc\d{3}', b'mnc001.mcc001', t)
    ips = []

    def keep(m):
        ips.append(ip_bytes(m.group()))
        return b'\x00%d\x01' % (len(ips) - 1)
    t = re.sub(rb'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)', keep, t)
    t = re.sub(rb'(?<=[:@+"])\d{3,6}(?=@)', lambda m: digest(m.group(), len(m.group()), b'0123456789'), t)
    t = re.sub(rb'(?<=tel:)\+?\d{3,6}(?=[;> ])', lambda m: digest(m.group(), len(m.group()), b'0123456789'), t)
    t = re.sub(rb'\d{7,}', digits, t)
    return re.sub(rb'\x00(\d+)\x01', lambda m: ips[int(m[1])], t)


def bdecode(b, i=0):
    c = b[i:i + 1]
    if c == b'i':
        e = b.index(b'e', i)
        return int(b[i + 1:e]), e + 1
    if c in (b'l', b'd'):
        out, i = [], i + 1
        while b[i:i + 1] != b'e':
            v, i = bdecode(b, i)
            out.append(v)
        return (dict(zip(out[::2], out[1::2])) if c == b'd' else out), i + 1
    colon = b.index(b':', i)
    n = int(b[i:colon])
    return b[colon + 1:colon + 1 + n], colon + 1 + n


def bencode(v):
    if isinstance(v, int):
        return b'i%de' % v
    if isinstance(v, bytes):
        return b'%d:' % len(v) + v
    if isinstance(v, list):
        return b'l' + b''.join(bencode(x) for x in v) + b'e'
    return b'd' + b''.join(bencode(k) + bencode(x) for k, x in v.items()) + b'e'


def bscrub(v):
    if isinstance(v, bytes):
        return scrub(v)
    if isinstance(v, list):
        return [bscrub(x) for x in v]
    if isinstance(v, dict):
        return {k: bscrub(x) for k, x in v.items()}  # keys are names, not data
    return v


def control(t):
    # rtpengine ng protocol: "cookie bencoded-dict". The cookie is random.
    cookie, _, rest = t.partition(b' ')
    v, end = bdecode(rest)
    if end != len(rest):
        raise ValueError('trailing bytes in a control message')
    return cookie + b' ' + bencode(bscrub(v))


def message(t):
    head, _, body = t.partition(b'\r\n\r\n')
    head, body = scrub(head), scrub(body)
    head = re.sub(rb'(?im)^(Content-Length|l)([ \t]*:[ \t]*)\d+', lambda m: m[1] + m[2] + str(len(body)).encode(), head)
    return head + b'\r\n\r\n' + body


def packets(raw):
    end = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>'}[raw[:4]]
    link = struct.unpack(end + 'I', raw[20:24])[0]
    off = {113: 16, 276: 20, 101: 0}[link]
    i = 24
    while i + 16 <= len(raw):
        s, us, n, _ = struct.unpack(end + 'IIII', raw[i:i + 16])
        p = raw[i + 16:i + 16 + n]
        i += 16 + n
        proto = {113: p[14:16], 276: p[:2], 101: b'\x08\x00'}[link]
        if proto == b'\x08\x00':
            yield s * 1000000 + us, p[off:]


def main(src, dst):
    out, streams, frags = [], {}, {}
    for ts, ip in packets(open(src, 'rb').read()):
        ihl = (ip[0] & 15) * 4
        ip = ip[:struct.unpack('>H', ip[2:4])[0]]
        a, b, l4 = ip[12:16], ip[16:20], ip[ihl:]
        fo = struct.unpack('>H', ip[6:8])[0]
        if fo & 0x3fff:  # fragment: collect until the last piece is there
            k = (a, b, ip[4:6], ip[9])
            frags.setdefault(k, {})[(fo & 0x1fff) * 8] = (l4, not fo & 0x2000)
            parts, at, done = frags[k], 0, False
            l4 = b''
            while at in parts and not done:
                d, done = parts[at]
                l4, at = l4 + d, at + len(d)
            if not done:
                continue
            del frags[k]
        if ip[9] == 17 and START.match(l4[8:]):
            out.append((ts, 17, a, b, l4[:4], l4[8:]))
        elif ip[9] == 17 and NG & set(struct.unpack('>HH', l4[:4])):
            out.append((ts, 17, a, b, l4[:4], (l4[8:],)))
        elif ip[9] == 6:
            data, seq = l4[(l4[12] >> 4) * 4:], struct.unpack('>I', l4[4:8])[0]
            if data:
                streams.setdefault((a, b, l4[:4]), []).append((seq, ts, data))
    for (a, b, ports), segs in streams.items():
        buf, marks, want = b'', [], None
        for seq, ts, data in sorted(segs):
            if want is not None and seq < want:
                data = data[want - seq:]
            if not data:
                continue
            if want is not None and seq > want and START.search(buf):
                print('gap in a TCP stream', file=sys.stderr)
            marks.append((len(buf), ts))
            buf += data
            want = max(want or 0, seq + len(data) if seq >= (want or 0) else want + len(data))
        i = 0
        while (m := START.search(buf, i)):
            e = buf.find(b'\r\n\r\n', m.start())
            if e < 0:
                break
            cl = re.search(rb'(?im)^(?:Content-Length|l)[ \t]*:[ \t]*(\d+)', buf[m.start():e])
            i = e + 4 + int(cl[1] if cl else 0)
            if i > len(buf):
                break
            ts = [t for o, t in marks if o < i][-1]  # when the last byte came
            out.append((ts, 6, a, b, ports, buf[m.start():i]))
    out.sort(key=lambda x: x[0])
    t0, seqs = out[0][0], {}
    with open(dst, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 101))
        for ts, proto, a, b, ports, data in out:
            data = control(data[0]) if isinstance(data, tuple) else message(data)
            a, b = (bytes(int(x) for x in ip_bytes(b'.'.join(str(y).encode() for y in z)).split(b'.')) for z in (a, b))
            if proto == 17:
                l4 = ports + struct.pack('>HH', 8 + len(data), 0) + data
            else:
                s = seqs.get((a, b, ports), 1)
                seqs[a, b, ports] = s + len(data)
                l4 = ports + struct.pack('>IIBBHHH', s, 1, 0x50, 0x18, 65535, 0, 0) + data
            p = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0) + a + b + l4
            t = ts - t0
            f.write(struct.pack('<IIII', t // 1000000, t % 1000000, len(p), len(p)) + p)
    print(len(out), 'messages,', sum(isinstance(x[5], tuple) for x in out), 'of them to or from rtpengine')


if __name__ == '__main__':
    for a in sys.argv[3:]:
        k, v = a.split('=')
        if k == 'ng':
            NG.add(int(v))
        else:
            NETS.append((k.encode(), v.encode()))
    main(*sys.argv[1:3])
