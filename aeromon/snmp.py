"""Minimal SNMPv2c client (GET / GETBULK walk), standard library only."""
import itertools
import socket

_rid = itertools.count(1)

# ASN.1 / SNMP type tags
INTEGER, OCTETS, NULL, OID, IPADDR = 0x02, 0x04, 0x05, 0x06, 0x40
COUNTER32, GAUGE32, TICKS, COUNTER64 = 0x41, 0x42, 0x43, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82


class SnmpError(Exception):
    pass


def _tlv(tag, value):
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + length + value


def _int(v):
    return _tlv(INTEGER, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _enc_oid(oid):
    parts = [int(x) for x in oid.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, (p & 0x7F) | 0x80)
            p >>= 7
        out += bytes(chunk)
    return _tlv(OID, out)


def _read(buf, i):
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + length], i + length


def _dec_oid(b):
    out = [b[0] // 40, b[0] % 40]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            out.append(v)
            v = 0
    return ".".join(map(str, out))


def _value(tag, raw):
    if tag == INTEGER:
        return int.from_bytes(raw, "big", signed=True) if raw else 0
    if tag in (COUNTER32, GAUGE32, TICKS, COUNTER64):
        return int.from_bytes(raw, "big") if raw else 0
    if tag == OCTETS:
        return bytes(raw)
    if tag == IPADDR:
        return ".".join(map(str, raw))
    if tag == OID:
        return _dec_oid(raw)
    return None


class Session:
    def __init__(self, host, community, timeout=2.0, retries=2, port=161):
        self.addr = (host, port)
        self.community = community.encode()
        self.timeout = timeout
        self.retries = retries

    def _request(self, pdu_tag, oids, non_rep=0, max_rep=0):
        rid = next(_rid) & 0x7FFFFFFF
        vbl = b"".join(_tlv(0x30, _enc_oid(o) + b"\x05\x00") for o in oids)
        pdu = _tlv(pdu_tag, _int(rid) + _int(non_rep) + _int(max_rep) + _tlv(0x30, vbl))
        msg = _tlv(0x30, _int(1) + _tlv(OCTETS, self.community) + pdu)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            for _ in range(self.retries + 1):
                s.sendto(msg, self.addr)
                try:
                    while True:
                        data = s.recv(65535)
                        result = self._parse(data, rid)
                        if result is not None:
                            return result
                except socket.timeout:
                    continue
        raise SnmpError(f"no response from {self.addr[0]}")

    @staticmethod
    def _parse(data, rid):
        _, msg, _ = _read(data, 0)
        i = 0
        _, _, i = _read(msg, i)          # version
        _, _, i = _read(msg, i)          # community
        _, pdu, _ = _read(msg, i)
        j = 0
        _, rid_raw, j = _read(pdu, j)
        if int.from_bytes(rid_raw, "big", signed=True) != rid:
            return None                  # stale reply, keep waiting
        _, err, j = _read(pdu, j)
        _, _, j = _read(pdu, j)
        if int.from_bytes(err, "big"):
            raise SnmpError(f"SNMP error-status {int.from_bytes(err, 'big')}")
        _, vbl, _ = _read(pdu, j)
        out, k = [], 0
        while k < len(vbl):
            _, vb, k = _read(vbl, k)
            _, ob, m = _read(vb, 0)
            tag, raw, _ = _read(vb, m)
            out.append((_dec_oid(ob), tag, _value(tag, raw)))
        return out

    def get(self, *oids):
        res = self._request(0xA0, list(oids))
        return {o: v for o, t, v in res if t not in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB)}

    def walk(self, root, max_rep=25):
        """Return {oid: value} for everything under root."""
        out, cur, prefix = {}, root, root + "."
        while True:
            res = self._request(0xA5, [cur], 0, max_rep)
            if not res:
                return out
            for oid, tag, val in res:
                if tag == END_OF_MIB or not oid.startswith(prefix):
                    return out
                out[oid] = val
                cur = oid
