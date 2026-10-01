"""Minimal Bitcoin transaction parser/serializer for generating test vectors."""
import hashlib


def _varint(b, i):
    n = b[i]
    if n < 0xFD:
        return n, i + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(b[i + 1:i + 1 + size], "little"), i + 1 + size


def _enc_varint(n):
    if n < 0xFD:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + n.to_bytes(2, "little")
    if n < 0x100000000:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def parse(raw):
    if isinstance(raw, str):
        raw = bytes.fromhex(raw)
    i = 0
    tx = {"version": int.from_bytes(raw[0:4], "little")}
    i = 4
    segwit = raw[i] == 0 and raw[i + 1] == 1
    if segwit:
        i += 2
    n, i = _varint(raw, i)
    tx["vin"] = []
    for _ in range(n):
        txid = raw[i:i + 32]
        vout = int.from_bytes(raw[i + 32:i + 36], "little")
        i += 36
        ln, i = _varint(raw, i)
        script = raw[i:i + ln]
        i += ln
        seq = int.from_bytes(raw[i:i + 4], "little")
        i += 4
        tx["vin"].append({"txid": txid, "vout": vout, "script_sig": script, "sequence": seq, "witness": []})
    n, i = _varint(raw, i)
    tx["vout"] = []
    for _ in range(n):
        value = int.from_bytes(raw[i:i + 8], "little")
        i += 8
        ln, i = _varint(raw, i)
        tx["vout"].append({"value": value, "script_pubkey": raw[i:i + ln]})
        i += ln
    if segwit:
        for vin in tx["vin"]:
            n, i = _varint(raw, i)
            for _ in range(n):
                ln, i = _varint(raw, i)
                vin["witness"].append(raw[i:i + ln])
                i += ln
    tx["locktime"] = int.from_bytes(raw[i:i + 4], "little")
    assert i + 4 == len(raw), "trailing bytes"
    return tx


def serialize(tx, witness=True):
    has_witness = witness and any(v["witness"] for v in tx["vin"])
    out = tx["version"].to_bytes(4, "little")
    if has_witness:
        out += b"\x00\x01"
    out += _enc_varint(len(tx["vin"]))
    for v in tx["vin"]:
        out += v["txid"] + v["vout"].to_bytes(4, "little") + _enc_varint(len(v["script_sig"])) + v["script_sig"]
        out += v["sequence"].to_bytes(4, "little")
    out += _enc_varint(len(tx["vout"]))
    for o in tx["vout"]:
        out += o["value"].to_bytes(8, "little") + _enc_varint(len(o["script_pubkey"])) + o["script_pubkey"]
    if has_witness:
        for v in tx["vin"]:
            out += _enc_varint(len(v["witness"]))
            for w in v["witness"]:
                out += _enc_varint(len(w)) + w
    out += tx["locktime"].to_bytes(4, "little")
    return out


def txid(tx):
    """Transaction id in display (reversed) byte order."""
    h = hashlib.sha256(hashlib.sha256(serialize(tx, witness=False)).digest()).digest()
    return h[::-1].hex()
