"""
msgpack_decode.py — dependency-free MessagePack decoder (observation/decoding only).

Decodes captured payload bytes into Python objects and a parallel TYPE tree used
for schema inference. It only READS bytes
it never encodes/injects/modifies.

Reference: MessagePack spec (github.com/msgpack/msgpack/blob/master/spec.md).
Handles: nil, bool, int (fix/8/16/32/64 signed+unsigned), float32/64,
str (fix/8/16/32), bin (8/16/32), array (fix/16/32), map (fix/16/32), ext,
and the timestamp extension (-1).

Map keys may be ints (common in compact game protocols → "field numbers") — these
are preserved. bin/ext are wrapped so the result is JSON-serialisable.
"""

import struct


class MsgpackError(Exception):
    pass


class Decoder:
    def __init__(self, buf, offset=0):
        self.b = buf
        self.o = offset
        self.n = len(buf)

    def _need(self, k):
        if self.o + k > self.n:
            raise MsgpackError(f"truncated: need {k} at {self.o}/{self.n}")

    def _u8(self):
        self._need(1)
        v = self.b[self.o]
        self.o += 1
        return v

    def _read(self, k):
        self._need(k)
        v = self.b[self.o : self.o + k]
        self.o += k
        return v

    def decode(self):
        """Return (value, type_node). type_node describes types for schema inference."""
        c = self._u8()
        # positive fixint
        if c <= 0x7F:
            return c, {"t": "int", "v": c}
        # negative fixint
        if c >= 0xE0:
            return c - 0x100, {"t": "int", "v": c - 0x100}
        # fixmap
        if 0x80 <= c <= 0x8F:
            return self._map(c & 0x0F)
        # fixarray
        if 0x90 <= c <= 0x9F:
            return self._array(c & 0x0F)
        # fixstr
        if 0xA0 <= c <= 0xBF:
            return self._str(c & 0x1F)
        if c == 0xC0:
            return None, {"t": "nil"}
        if c == 0xC2:
            return False, {"t": "bool"}
        if c == 0xC3:
            return True, {"t": "bool"}
        if c == 0xC4:
            return self._bin(self._u8())
        if c == 0xC5:
            return self._bin(struct.unpack(">H", self._read(2))[0])
        if c == 0xC6:
            return self._bin(struct.unpack(">I", self._read(4))[0])
        if c == 0xC7:
            ln = self._u8()
            return self._ext(ln)
        if c == 0xC8:
            ln = struct.unpack(">H", self._read(2))[0]
            return self._ext(ln)
        if c == 0xC9:
            ln = struct.unpack(">I", self._read(4))[0]
            return self._ext(ln)
        if c == 0xCA:
            v = struct.unpack(">f", self._read(4))[0]
            return v, {"t": "float32"}
        if c == 0xCB:
            v = struct.unpack(">d", self._read(8))[0]
            return v, {"t": "float64"}
        if c == 0xCC:
            v = self._u8()
            return v, {"t": "uint8", "v": v}
        if c == 0xCD:
            v = struct.unpack(">H", self._read(2))[0]
            return v, {"t": "uint16", "v": v}
        if c == 0xCE:
            v = struct.unpack(">I", self._read(4))[0]
            return v, {"t": "uint32", "v": v}
        if c == 0xCF:
            v = struct.unpack(">Q", self._read(8))[0]
            return v, {"t": "uint64", "v": v}
        if c == 0xD0:
            v = struct.unpack(">b", self._read(1))[0]
            return v, {"t": "int8", "v": v}
        if c == 0xD1:
            v = struct.unpack(">h", self._read(2))[0]
            return v, {"t": "int16", "v": v}
        if c == 0xD2:
            v = struct.unpack(">i", self._read(4))[0]
            return v, {"t": "int32", "v": v}
        if c == 0xD3:
            v = struct.unpack(">q", self._read(8))[0]
            return v, {"t": "int64", "v": v}
        if c == 0xD9:
            return self._str(self._u8())
        if c == 0xDA:
            return self._str(struct.unpack(">H", self._read(2))[0])
        if c == 0xDB:
            return self._str(struct.unpack(">I", self._read(4))[0])
        if c == 0xDC:
            return self._array(struct.unpack(">H", self._read(2))[0])
        if c == 0xDD:
            return self._array(struct.unpack(">I", self._read(4))[0])
        if c == 0xDE:
            return self._map(struct.unpack(">H", self._read(2))[0])
        if c == 0xDF:
            return self._map(struct.unpack(">I", self._read(4))[0])
        if c in (0xD4, 0xD5, 0xD6, 0xD7, 0xD8):
            # fixext 1/2/4/8/16
            ln = {0xD4: 1, 0xD5: 2, 0xD6: 4, 0xD7: 8, 0xD8: 16}[c]
            return self._ext(ln)
        raise MsgpackError(f"unknown msgpack byte 0x{c:02x} at {self.o - 1}")

    def _str(self, ln):
        raw = self._read(ln)
        try:
            s = raw.decode("utf-8")
            return s, {"t": "str", "len": ln}
        except UnicodeDecodeError:
            return {"$str_raw": raw.hex()}, {"t": "str?", "len": ln}

    def _bin(self, ln):
        raw = self._read(ln)
        return {"$bin": raw.hex(), "len": ln}, {"t": "bin", "len": ln}

    def _ext(self, ln):
        code = struct.unpack(">b", self._read(1))[0]
        raw = self._read(ln)
        if code == -1:
            # timestamp extension
            return {"$timestamp_ext": raw.hex()}, {"t": "timestamp"}
        return {"$ext": code, "data": raw.hex()}, {"t": "ext", "code": code}

    def _array(self, cnt):
        vals, types = [], []
        for _ in range(cnt):
            v, tn = self.decode()
            vals.append(v)
            types.append(tn)
        return vals, {"t": "array", "len": cnt, "items": types}

    def _map(self, cnt):
        d = {}
        fields = {}
        for _ in range(cnt):
            k, kt = self.decode()
            v, vt = self.decode()
            key = k if isinstance(k, (int, str)) else str(k)
            d[key] = v
            fields[key] = vt
        return d, {"t": "map", "len": cnt, "fields": fields}


def decode(buf, offset=0):
    """Decode one msgpack object. Returns (value, type_node, bytes_consumed)."""
    dec = Decoder(buf, offset)
    val, tnode = dec.decode()
    return val, tnode, dec.o - offset


def to_jsonable(obj):
    """Convert decoded object (may have int map keys) to a JSON-safe structure."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kk = f"#{k}" if isinstance(k, int) else k
            out[kk] = to_jsonable(v)
        return out
    if isinstance(obj, list):
        return [to_jsonable(x) for x in obj]
    return obj


if __name__ == "__main__":
    # tiny smoke test: fixmap {1: "login", 2: [1,2,3]}
    sample = bytes([0x82, 0x01, 0xA5]) + b"login" + bytes([0x02, 0x93, 0x01, 0x02, 0x03])
    v, t, n = decode(sample)
    print("decoded:", v, "consumed:", n)
