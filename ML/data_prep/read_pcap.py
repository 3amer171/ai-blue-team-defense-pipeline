"""Reads DNS questions out of network recordings (.pcap and .pcapng). Only the standard library is used.
The files are data only: nothing inside them is ever run."""
import struct

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 25: "KEY", 28: "AAAA", 33: "SRV", 65: "HTTPS", 65399: "PRIVATE"}


def packets(data):
    """Yields (time in seconds, link type, bytes) for both file formats."""
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":                          # pcapng: a list of blocks
        pos, end, links = 0, "<", []
        while pos + 12 <= len(data):
            if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
                end, links = ("<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"), []
            kind, size = struct.unpack(end + "II", data[pos:pos + 8])
            if size < 12:
                return
            body = data[pos + 8:pos + size - 4]
            if kind == 1:                                       # interface: link type and clock resolution
                tick, o = 1e-6, 8
                while o + 4 <= len(body):
                    code, n = struct.unpack(end + "HH", body[o:o + 4])
                    if code == 9 and n:
                        r = body[o + 4]
                        tick = 2.0 ** -(r & 127) if r & 128 else 10.0 ** -r
                    if code == 0:
                        break
                    o += 4 + (n + 3) // 4 * 4
                links.append((struct.unpack(end + "H", body[:2])[0], tick))
            elif kind == 6 and len(body) >= 20:                 # one packet
                i, high, low, n = struct.unpack(end + "IIII", body[:16])
                if i < len(links):
                    yield ((high << 32) | low) * links[i][1], links[i][0], body[20:20 + n]
            pos += size
        return
    end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    tick = 1e-9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
    link, pos = struct.unpack(end + "I", data[20:24])[0], 24
    while pos + 16 <= len(data):
        sec, part, n, _ = struct.unpack(end + "IIII", data[pos:pos + 16])
        yield sec + part * tick, link, data[pos + 16:pos + 16 + n]
        pos += 16 + n


def question(link, p):
    """(client address, name, type) if this packet is a DNS question, else None."""
    at = {1: 14, 101: 0, 12: 0, 113: 16, 276: 20, 0: 4}.get(link)
    if at is None or len(p) < at + 20:
        return None
    if link == 1:
        while p[at - 2:at] in (b"\x81\x00", b"\x88\xa8"):      # skip VLAN labels
            at += 4
    version = p[at] >> 4
    if version == 4:
        proto, src, up = p[at + 9], ".".join(map(str, p[at + 12:at + 16])), at + (p[at] & 15) * 4
    elif version == 6 and len(p) > at + 40:
        proto, src, up = p[at + 6], p[at + 8:at + 24].hex(), at + 40
    else:
        return None
    if proto != 17 or len(p) < up + 20:
        return None
    port, d = struct.unpack(">H", p[up + 2:up + 4])[0], p[up + 8:]
    if port not in (53, 5353, 5300) or d[2] & 0x80 or struct.unpack(">H", d[4:6])[0] < 1:   # answers have the top bit set
        return None
    labels, i = [], 12
    while i < len(d) and d[i]:
        n = d[i]
        if n > 63:
            return None
        labels.append(d[i + 1:i + 1 + n].decode("latin-1"))
        i += n + 1
    if i + 3 > len(d) or not labels or port == 5353:
        return None
    kind = struct.unpack(">H", d[i + 1:i + 3])[0]
    return src, ".".join(labels), TYPES.get(kind, str(kind))


def questions(path):
    """All DNS questions of one recording: [(time, client, name, type), ...] in time order. Repeats of the same packet are dropped."""
    out, last = [], {}
    for t, link, p in packets(open(path, "rb").read()):
        q = question(link, p)
        if q and t - last.get(q, -9) > 0.001:
            out.append((t, *q))
        if q:
            last[q] = t
    return sorted(out)
