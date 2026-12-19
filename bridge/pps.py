"""DogePoW Pay-Per-Share (PPS) engine, pool hot wallet, SQLite accounting, and local HTTP JSON API.

Pure Python (standard library only). Supports both $WORK (token_id = 0) and all deployed DogePoW
tokens (token_id > 0) across Stratum (hardware/ASIC) and browser/phone mining, with a 2% pool fee
(miners receive 98% of exact integer expected share value).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import sqlite3
import struct
import subprocess
import threading
import time
from collections import deque
import uuid
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

import dogepow as d
import indexer as ref

# ---------- constants ----------

PPS_FEE_BPS = 200  # 2.00% pool fee -> miners receive 98.00%
PPS_FEE_PERCENT = 2
DUST_KOINU = 1_000_000  # 0.01 DOGE output for DogePoW assets
DEFAULT_FEE_KOINU = 1_000_000  # 0.01 DOGE conservative tx fee (~1 DOGE/kB min relay on Dogecoin)
PPS_WITHDRAW_GAS_KOINU = int(os.environ.get('DOGEPOW_PPS_WITHDRAW_GAS_KOINU', '3000000'))  # 0.03 DOGE self-sustaining claim-gas contribution
PPS_RESERVATION_TTL_SEC = 90  # 90 seconds for miner to sign & finalize a prepared withdrawal
PPS_PREPARE_WINDOW_SEC = 120  # anti-griefing window for repeated prepare_withdraw calls
PPS_PREPARE_MAX_PER_WINDOW = 3  # max uncompleted prepares per address in window
PPS_CANCEL_COOLDOWN_SEC = 10  # cooldown after cancelling before re-preparing
PPS_QUOTE_TTL_SEC = 120  # 120s for non-locking withdraw quote (B9)
PPS_EN1_LEASE_TTL_SEC = 600  # 10 min server-issued en1 lease (B6)
PPS_EN1_LEASE_MAX = 10_000
PPS_SHARE_RPM = int(os.environ.get('DOGEPOW_PPS_SHARE_RPM', '120'))  # per-IP /pps/share rate limit (B5)
PPS_PREPARE_RPM = int(os.environ.get('DOGEPOW_PPS_PREPARE_RPM', '10'))  # per-IP /pps/withdraw/prepare rate limit (B5)
PPS_BROADCAST_TIMEOUT_SEC = 600  # re-queue dropped claim tx after 10 min (B7)
DEFAULT_WALLET_PATH = (
    r"C:\ProgramData\dogepow-pool\pps-wallet.json"
    if os.name == "nt"
    else os.path.expanduser("~/.dogepow-pool/pps-wallet.json")
)
DEFAULT_DB_PATH = (
    r"C:\ProgramData\dogepow-pool\pps.db"
    if os.name == "nt"
    else os.path.expanduser("~/.dogepow-pool/pps.db")
)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
VERSIONS = {"mainnet": (0x1E, 0x16), "testnet": (0x71, 0xC4), "regtest": (0x6F, 0xC4)}
WIF_VERSION = {"mainnet": 0x9E, "testnet": 0xF1, "regtest": 0xF1}

# secp256k1 curve parameters
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)


# ---------- base58 / address / hash160 ----------

def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(B58[r])
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        idx = B58.find(c)
        if idx < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58check_encode(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + chk)


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    if len(raw) < 5:
        raise ValueError("too short")
    payload, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != chk:
        raise ValueError("bad checksum")
    return payload


def decode_address(addr: str, network: str) -> tuple[int, bytes]:
    payload = b58check_decode(addr)
    if len(payload) != 21:
        raise ValueError("bad address length")
    p2pkh, p2sh = VERSIONS[network]
    if payload[0] == p2pkh:
        return d.SCRIPT_P2PKH, payload[1:]
    if payload[0] == p2sh:
        return d.SCRIPT_P2SH, payload[1:]
    raise ValueError(f"not a {network} Dogecoin address")


def encode_address(script_type: int, h160: bytes, network: str) -> str:
    ver = VERSIONS[network][0 if script_type == d.SCRIPT_P2PKH else 1]
    return b58check_encode(bytes([ver]) + h160)


def payout_script(script_type: int, h160: bytes) -> bytes:
    if script_type == d.SCRIPT_P2PKH:
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    return b"\xa9\x14" + h160 + b"\x87"


def hash160(data: bytes) -> bytes:
    s = hashlib.sha256(data).digest()
    r = hashlib.new("ripemd160")
    r.update(s)
    return r.digest()


# ---------- pure-Python secp256k1 & RFC 6979 ECDSA ----------

def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k: int, p: tuple[int, int] = _G) -> tuple[int, int]:
    res = None
    addend: tuple[int, int] | None = p
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    assert res is not None
    return res


def privkey_to_compressed_pubkey(priv_int: int) -> bytes:
    x, y = _point_mul(priv_int)
    prefix = b"\x02" if (y & 1) == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def _rfc6979_k(priv_int: int, z_bytes: bytes) -> int:
    x = priv_int.to_bytes(32, "big")
    h1 = z_bytes
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign_ecdsa_der(priv_int: int, sighash32: bytes) -> bytes:
    z = int.from_bytes(sighash32, "big") % _N
    while True:
        k = _rfc6979_k(priv_int, sighash32)
        rx, _ = _point_mul(k)
        r = rx % _N
        if r == 0:
            continue
        s = (pow(k, _N - 2, _N) * (z + r * priv_int)) % _N
        if s == 0:
            continue
        if s > _N // 2:  # BIP 62 low-S canonical signature
            s = _N - s
        body = _der_int(r) + _der_int(s)
        return b"\x30" + bytes([len(body)]) + body


# ---------- legacy Dogecoin P2PKH tx builder & signer ----------

def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data


def build_and_sign_p2pkh_tx(
    inputs: list[tuple[str, int, bytes]],
    outputs: list[tuple[int, bytes]],
    priv_int: int,
    pubkey: bytes,
) -> bytes:
    """Build and sign a legacy Dogecoin transaction where every input is P2PKH owned by priv_int.

    inputs:  list of (txid_display_hex, vout, prev_script_pubkey)
    outputs: list of (value_koinu, script_pubkey)
    """
    version = struct.pack("<I", 1)
    locktime = struct.pack("<I", 0)
    out_bytes = _compact_size(len(outputs)) + b"".join(
        struct.pack("<Q", val) + _compact_size(len(spk)) + spk for val, spk in outputs
    )
    sigs: list[bytes] = []
    for idx in range(len(inputs)):
        in_parts = [_compact_size(len(inputs))]
        for j, (txid_hex, vout, spk) in enumerate(inputs):
            prev_txid = bytes.fromhex(txid_hex)[::-1]
            script = spk if j == idx else b""
            in_parts.append(prev_txid + struct.pack("<I", vout) + _compact_size(len(script)) + script + b"\xff\xff\xff\xff")
        preimage = version + b"".join(in_parts) + out_bytes + locktime + struct.pack("<I", 1)  # SIGHASH_ALL
        sighash = d.sha256d(preimage)
        sig = sign_ecdsa_der(priv_int, sighash) + b"\x01"
        sigs.append(_push_data(sig) + _push_data(pubkey))

    final_in = [_compact_size(len(inputs))]
    for (txid_hex, vout, _), script_sig in zip(inputs, sigs):
        prev_txid = bytes.fromhex(txid_hex)[::-1]
        final_in.append(prev_txid + struct.pack("<I", vout) + _compact_size(len(script_sig)) + script_sig + b"\xff\xff\xff\xff")
    return version + b"".join(final_in) + out_bytes + locktime



def _parse_pubkey(pubkey: bytes) -> tuple[int, int]:
    if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
        x = int.from_bytes(pubkey[1:], "big")
        if x >= _P:
            raise ValueError("Invalid compressed pubkey x")
        y2 = (pow(x, 3, _P) + 7) % _P
        y = pow(y2, (_P + 1) // 4, _P)
        if (y * y) % _P != y2:
            raise ValueError("Pubkey point not on secp256k1")
        if (y & 1) != (pubkey[0] & 1):
            y = _P - y
        return (x, y)
    if len(pubkey) == 65 and pubkey[0] == 0x04:
        x = int.from_bytes(pubkey[1:33], "big")
        y = int.from_bytes(pubkey[33:65], "big")
        if x >= _P or y >= _P or (y * y - (pow(x, 3, _P) + 7)) % _P != 0:
            raise ValueError("Invalid uncompressed pubkey")
        return (x, y)
    raise ValueError("Unsupported pubkey encoding")


def _parse_der_sig(der: bytes) -> tuple[int, int]:
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise ValueError("Invalid DER signature header")
    pos = 2
    if der[pos] != 0x02:
        raise ValueError("Invalid DER r marker")
    rlen = der[pos + 1]
    pos += 2
    r = int.from_bytes(der[pos : pos + rlen], "big")
    pos += rlen
    if pos + 2 > len(der) or der[pos] != 0x02:
        raise ValueError("Invalid DER s marker")
    slen = der[pos + 1]
    pos += 2
    if pos + slen != len(der):
        raise ValueError("Invalid DER signature length")
    s = int.from_bytes(der[pos : pos + slen], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        raise ValueError("DER signature integer out of range")
    return r, s


def verify_ecdsa_der(pubkey: bytes, sighash32: bytes, der_sig: bytes) -> bool:
    try:
        pt = _parse_pubkey(pubkey)
        r, s = _parse_der_sig(der_sig)
    except Exception:
        return False
    z = int.from_bytes(sighash32, "big")
    w = pow(s, _N - 2, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    p1 = _point_mul(u1)
    p2 = _point_mul(u2, pt)
    res = _point_add(p1, p2)
    if res is None:
        return False
    return (res[0] % _N) == r


def _read_compact_size(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("Unexpected EOF reading compact size")
    b0 = buf[pos]
    pos += 1
    if b0 < 0xFD:
        return b0, pos
    if b0 == 0xFD:
        return struct.unpack_from("<H", buf, pos)[0], pos + 2
    if b0 == 0xFE:
        return struct.unpack_from("<I", buf, pos)[0], pos + 4
    return struct.unpack_from("<Q", buf, pos)[0], pos + 8


def build_unsigned_tx(inputs: list[tuple[str, int]], outputs: list[tuple[int, bytes]]) -> bytes:
    version = struct.pack("<I", 1)
    locktime = struct.pack("<I", 0)
    in_parts = [_compact_size(len(inputs))]
    for txid_hex, vout in inputs:
        in_parts.append(bytes.fromhex(txid_hex)[::-1] + struct.pack("<I", vout) + b"\x00" + b"\xff\xff\xff\xff")
    out_bytes = _compact_size(len(outputs)) + b"".join(
        struct.pack("<Q", val) + _compact_size(len(spk)) + spk for val, spk in outputs
    )
    return version + b"".join(in_parts) + out_bytes + locktime


def legacy_sighash_all(
    inputs: list[tuple[str, int, bytes]], outputs: list[tuple[int, bytes]], idx: int
) -> bytes:
    version = struct.pack("<I", 1)
    locktime = struct.pack("<I", 0)
    out_bytes = _compact_size(len(outputs)) + b"".join(
        struct.pack("<Q", val) + _compact_size(len(spk)) + spk for val, spk in outputs
    )
    in_parts = [_compact_size(len(inputs))]
    for j, (txid_hex, vout, spk) in enumerate(inputs):
        prev_txid = bytes.fromhex(txid_hex)[::-1]
        script = spk if j == idx else b""
        in_parts.append(prev_txid + struct.pack("<I", vout) + _compact_size(len(script)) + script + b"\xff\xff\xff\xff")
    preimage = version + b"".join(in_parts) + out_bytes + locktime + struct.pack("<I", 1)
    return d.sha256d(preimage)


def assemble_signed_tx(
    inputs: list[tuple[str, int]], script_sigs: list[bytes], outputs: list[tuple[int, bytes]]
) -> bytes:
    if len(inputs) != len(script_sigs):
        raise ValueError("Mismatched inputs and script_sigs")
    version = struct.pack("<I", 1)
    locktime = struct.pack("<I", 0)
    in_parts = [_compact_size(len(inputs))]
    for (txid_hex, vout), ssig in zip(inputs, script_sigs):
        in_parts.append(
            bytes.fromhex(txid_hex)[::-1]
            + struct.pack("<I", vout)
            + _compact_size(len(ssig))
            + ssig
            + b"\xff\xff\xff\xff"
        )
    out_bytes = _compact_size(len(outputs)) + b"".join(
        struct.pack("<Q", val) + _compact_size(len(spk)) + spk for val, spk in outputs
    )
    return version + b"".join(in_parts) + out_bytes + locktime


def _psbt_kv(key: bytes, val: bytes) -> bytes:
    return _compact_size(len(key)) + key + _compact_size(len(val)) + val


def _unsigned_tx_counts(tx: bytes) -> tuple[int, int]:
    pos = 4  # version
    n_in, pos = _read_compact_size(tx, pos)
    for _ in range(n_in):
        pos += 36  # txid + vout
        slen, pos = _read_compact_size(tx, pos)
        pos += slen + 4  # scriptSig + sequence
    n_out, pos = _read_compact_size(tx, pos)
    return n_in, n_out


def build_psbt(
    unsigned_tx: bytes,
    prev_txs: list[bytes],
    sighash_types: list[int | None] | None = None,
) -> bytes:
    n_in, n_out = _unsigned_tx_counts(unsigned_tx)
    if len(prev_txs) != n_in:
        raise ValueError("prev_txs count must match unsigned_tx inputs")
    parts = [b"psbt\xff"]
    # Global map
    parts.append(_psbt_kv(b"\x00", unsigned_tx))
    parts.append(b"\x00")
    # Input maps
    for i, ptx in enumerate(prev_txs):
        parts.append(_psbt_kv(b"\x00", ptx))  # PSBT_IN_NON_WITNESS_UTXO
        if sighash_types and i < len(sighash_types) and sighash_types[i] is not None:
            parts.append(_psbt_kv(b"\x03", struct.pack("<I", int(sighash_types[i]))))  # PSBT_IN_SIGHASH_TYPE
        parts.append(b"\x00")
    # Output maps
    parts.append(b"\x00" * n_out)
    return b"".join(parts)


def _decode_psbt_str(raw: str) -> bytes:
    """Decode a PSBT string encoded as either hex or base64 (e.g. cHNidP8...)."""
    s = raw.strip()
    if s.startswith("cHNidP8"):
        return base64.b64decode(s, validate=True)
    return bytes.fromhex(s)


def parse_psbt(psbt_bytes: bytes) -> tuple[bytes, list[dict[str, Any]]]:
    if not psbt_bytes.startswith(b"psbt\xff"):
        raise ValueError("Invalid PSBT magic bytes")
    pos = 5

    def read_map(cur_pos: int) -> tuple[list[tuple[bytes, bytes]], int]:
        items: list[tuple[bytes, bytes]] = []
        while True:
            klen, cur_pos = _read_compact_size(psbt_bytes, cur_pos)
            if klen == 0:
                return items, cur_pos
            key = psbt_bytes[cur_pos : cur_pos + klen]
            cur_pos += klen
            vlen, cur_pos = _read_compact_size(psbt_bytes, cur_pos)
            val = psbt_bytes[cur_pos : cur_pos + vlen]
            cur_pos += vlen
            items.append((key, val))

    gmap, pos = read_map(pos)
    unsigned_tx = None
    for k, v in gmap:
        if k == b"\x00":
            unsigned_tx = v
            break
    if unsigned_tx is None:
        raise ValueError("PSBT missing global unsigned tx")
    n_in, n_out = _unsigned_tx_counts(unsigned_tx)
    input_maps: list[dict[str, Any]] = []
    for _ in range(n_in):
        imap, pos = read_map(pos)
        psigs: dict[bytes, bytes] = {}
        final_ssig: bytes | None = None
        for k, v in imap:
            if len(k) > 1 and k[0] == 0x02:
                psigs[k[1:]] = v
            elif k == b"\x07":
                final_ssig = v
        input_maps.append({"partial_sigs": psigs, "final_scriptsig": final_ssig})
    for _ in range(n_out):
        _, pos = read_map(pos)
    return unsigned_tx, input_maps


def _parse_p2pkh_scriptsig(ssig: bytes) -> tuple[bytes, bytes] | None:
    if len(ssig) < 4:
        return None
    a = ssig[0]
    if a == 0 or a > 75 or len(ssig) < a + 2:
        return None
    b = ssig[a + 1]
    if b == 0 or b > 75 or len(ssig) != a + 2 + b:
        return None
    return ssig[1 : 1 + a], ssig[a + 2 :]


def extract_p2pkh_sig(inp_map: dict[str, Any], expected_h160: bytes) -> tuple[bytes, bytes]:
    psigs: dict[bytes, bytes] = inp_map.get("partial_sigs") or {}
    for pub, sig in psigs.items():
        if hash160(pub) == expected_h160:
            if not sig or sig[-1] != 0x01:
                raise ValueError("Signature must use SIGHASH_ALL (0x01)")
            return sig, pub
    fss = inp_map.get("final_scriptsig")
    if fss:
        parsed = _parse_p2pkh_scriptsig(fss)
        if parsed:
            sig, pub = parsed
            if hash160(pub) == expected_h160:
                if not sig or sig[-1] != 0x01:
                    raise ValueError("Signature must use SIGHASH_ALL (0x01)")
                return sig, pub
    raise ValueError("Missing signature for expected miner address")


def edict_section(out: int, amount: int) -> bytes:
    return bytes([d.SEC_EDICT]) + d.varint(out) + d.varint(amount)


def pointer_section(out: int) -> bytes:
    return bytes([d.SEC_POINTER]) + d.varint(out)


# ---------- pool hot wallet ----------

class PpsWallet:
    """Dedicated Dogecoin P2PKH hot wallet for PPS pool claims and payouts. Stored outside git."""

    def __init__(self, path: str, network: str = "mainnet"):
        self.path = path
        self.network = network
        self._priv_int: int = 0
        self.pubkey: bytes = b""
        self.hash160: bytes = b""
        self.script_type: int = d.SCRIPT_P2PKH
        self.address: str = ""
        self._load_or_create()

    def _load_or_create(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            wif = data["wif"]
            raw = b58check_decode(wif)
            if len(raw) != 34 or raw[-1] != 0x01:
                raise ValueError("PPS wallet WIF must be a compressed key")
            self._priv_int = int.from_bytes(raw[1:33], "big")
            self.pubkey = privkey_to_compressed_pubkey(self._priv_int)
            self.hash160 = hash160(self.pubkey)
            self.address = encode_address(d.SCRIPT_P2PKH, self.hash160, self.network)
            if data.get("network") == self.network and data.get("address") != self.address:
                raise ValueError("PPS wallet address mismatch")
            return

        # Generate fresh secp256k1 private key
        while True:
            cand = int.from_bytes(os.urandom(32), "big")
            if 1 <= cand < _N:
                self._priv_int = cand
                break
        self.pubkey = privkey_to_compressed_pubkey(self._priv_int)
        self.hash160 = hash160(self.pubkey)
        self.address = encode_address(d.SCRIPT_P2PKH, self.hash160, self.network)
        wif_payload = bytes([WIF_VERSION[self.network]]) + self._priv_int.to_bytes(32, "big") + b"\x01"
        wif = b58check_encode(wif_payload)
        payload = {
            "network": self.network,
            "address": self.address,
            "pubkey_hex": self.pubkey.hex(),
            "hash160_hex": self.hash160.hex(),
            "wif": wif,
            "created": int(time.time()),
        }
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp, self.path)
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        try:
            if os.name == "nt":
                user = os.environ.get("USERNAME") or ""
                if user:
                    subprocess.run(
                        ["icacls", self.path, "/inheritance:r", "/grant:r", f"{user}:(R,W)", "SYSTEM:(F)"],
                        capture_output=True,
                        timeout=10,
                    )
            else:
                os.chmod(self.path, 0o600)
        except Exception:
            pass

    def script_pubkey(self) -> bytes:
        return payout_script(self.script_type, self.hash160)

    def sign_tx(self, inputs: list[tuple[str, int, bytes]], outputs: list[tuple[int, bytes]]) -> bytes:
        return build_and_sign_p2pkh_tx(inputs, outputs, self._priv_int, self.pubkey)


# ---------- exact integer PPS math ----------

def compute_pps_credit(current_reward: int, full_target: int, share_target: int, fee_bps: int = PPS_FEE_BPS) -> int:
    """Exact integer PPS credit for one accepted share (no floating-point drift).

    Smaller target = harder. Probability a valid share also hits full network difficulty is
    full_target / share_target (capped at 1 when share_target <= full_target).
    Miner receives (10000 - fee_bps) / 10000 of expected reward (98% at 2% fee).
    """
    if current_reward <= 0 or full_target <= 0 or share_target <= 0:
        return 0
    keep_bps = max(0, 10_000 - fee_bps)
    if share_target <= full_target:
        return (current_reward * keep_bps) // 10_000
    return (current_reward * full_target * keep_bps) // (share_target * 10_000)


def min_payout_for_token(token_id: int, divisibility: int = 8, per_claim: int = 0) -> int:
    """Minimum pending balance (base units) before a miner can withdraw on-chain."""
    if token_id == 0:
        return 1 * (10 ** 8)  # 1 WORK (a small part of a 2,500 WORK claim; a withdrawal costs ~0.04 DOGE)
    unit = 10 ** min(max(divisibility, 0), 8)
    if per_claim > 0:
        return max(1, min(max(1, per_claim // 100), 1 * unit))
    return max(1, 1 * unit)


def parse_share_diff(raw) -> float | None:
    """A share difficulty a browser miner asks for (its own speed decides it), or None."""
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) and v > 0 else None


def browser_share_target(full_target: int, reward: int, device: str = "cpu", max_target: int = d.DIFF1_TARGET,
                         want_diff: float | None = None) -> int:
    """Pick a browser-friendly share target so phones/CPUs/GPUs get steady accepted shares
    while ensuring credit >= 1 base unit whenever possible.

    `want_diff`: a fast device asks for a harder share (fewer submissions, each credited in
    proportion, since credit follows the share target). It can only make shares harder than the
    device default, never easier, and never harder than a full solution.
    """
    # Browser CPU: ~500 kH/s -> ~4M hashes/share (~8s) -> diff ~0.001 -> target = DIFF1_TARGET * 1000
    # Browser GPU: ~20 MH/s -> ~80M hashes/share (~4s) -> diff ~0.02 -> target = DIFF1_TARGET * 50
    max_256 = (1 << 256) - 1
    if device == "gpu":
        desired = min(max_256, d.DIFF1_TARGET * 50)
    else:
        desired = min(max_256, d.DIFF1_TARGET * 1000)
    if want_diff is not None:
        desired = min(desired, max(1, int(d.DIFF1_TARGET / want_diff)))
    # Never easier than what still produces >= 1 base unit of PPS credit (when reward > 0)
    if reward > 0 and full_target > 0:
        max_paying = (reward * full_target * (10_000 - PPS_FEE_BPS)) // 10_000
        if max_paying > 0:
            desired = min(desired, max_paying)
    # Never harder than full_target (unless full_target itself is huge)
    return max(full_target, min(desired, max_256))


# ---------- SQLite PPS accounting ----------


class SlidingWindowRateLimiter:
    """Thread-safe bounded per-IP sliding-window rate limiter (B5)."""
    def __init__(self, max_requests: int, window_sec: float = 60.0, max_keys: int = 10_000):
        self.max_requests = max(1, int(max_requests))
        self.window_sec = float(window_sec)
        self.max_keys = max(64, int(max_keys))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        cutoff = t - self.window_sec
        with self._lock:
            dq = self._hits.get(key)
            if dq is None:
                if len(self._hits) >= self.max_keys:
                    self._hits.pop(next(iter(self._hits)), None)
                dq = deque()
                self._hits[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False
            dq.append(t)
            return True


class PpsStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pps_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                work_hash TEXT UNIQUE NOT NULL,
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                anchor_height INTEGER NOT NULL,
                share_target TEXT NOT NULL,
                full_target TEXT NOT NULL,
                reward TEXT NOT NULL,
                credit TEXT NOT NULL,
                is_solution INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'stratum',
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_shares_addr ON pps_shares(address, token_id);
            CREATE INDEX IF NOT EXISTS idx_pps_shares_time ON pps_shares(created_at);

            CREATE TABLE IF NOT EXISTS pps_balances (
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                divisibility INTEGER NOT NULL DEFAULT 8,
                earned TEXT NOT NULL DEFAULT '0',
                paid TEXT NOT NULL DEFAULT '0',
                pending TEXT NOT NULL DEFAULT '0',
                shares INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (address, token_id)
            );

            CREATE TABLE IF NOT EXISTS pps_pool_solutions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                work_hash TEXT UNIQUE NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                anchor_height INTEGER NOT NULL,
                claim_by_height INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                claim_txid TEXT,
                error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_sol_status ON pps_pool_solutions(status, anchor_height);

            CREATE TABLE IF NOT EXISTS pps_payouts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                amount TEXT NOT NULL,
                status TEXT NOT NULL,
                txid TEXT,
                error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_payouts_addr ON pps_payouts(address, created_at);

            CREATE TABLE IF NOT EXISTS pps_withdraw_reservations (
                id TEXT PRIMARY KEY,
                payout_id INTEGER NOT NULL,
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                divisibility INTEGER NOT NULL,
                amount TEXT NOT NULL,
                unsigned_tx_hex TEXT NOT NULL,
                meta_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_res_status ON pps_withdraw_reservations(status, expires_at);
            """
        )
        # Additive schema migrations for confirmed-claim PPLNS (B2/B3) & broadcast tracking (B7)
        for stmt in (
            "ALTER TABLE pps_shares ADD COLUMN share_diff REAL NOT NULL DEFAULT 0",
            "ALTER TABLE pps_balances ADD COLUMN estimated TEXT NOT NULL DEFAULT '0'",
            "ALTER TABLE pps_pool_solutions ADD COLUMN reward TEXT NOT NULL DEFAULT '0'",
            "ALTER TABLE pps_pool_solutions ADD COLUMN distributed INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE pps_pool_solutions ADD COLUMN broadcast_at INTEGER NOT NULL DEFAULT 0",
        ):
            try:
                self.conn.execute(stmt)
            except sqlite3.OperationalError:
                pass

    def record_share(
        self,
        *,
        work_hash: str,
        address: str,
        token_id: int,
        ticker: str,
        divisibility: int,
        anchor_height: int,
        share_target: int,
        full_target: int,
        reward: int,
        credit: int,
        is_solution: bool,
        source: str,
        solution_payload: dict | None = None,
        claim_by_height: int = 0,
    ) -> tuple[bool, int, int, int]:
        """Atomically deduplicate and record a PPS share.

        Returns (accepted, new_pending, new_earned, new_shares).
        If work_hash already exists, returns (False, current_pending, current_earned, current_shares).
        """
        now = int(time.time())
        share_diff = float(d.DIFF1_TARGET) / float(max(share_target, 1))
        with self._lock:
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                exists = cur.execute("SELECT 1 FROM pps_shares WHERE work_hash = ?", (work_hash,)).fetchone()
                if exists:
                    row = cur.execute(
                        "SELECT pending, earned, shares, estimated FROM pps_balances WHERE address = ? AND token_id = ?",
                        (address, token_id),
                    ).fetchone()
                    cur.execute("ROLLBACK")
                    if row:
                        return False, int(row["pending"]), int(row["earned"]), int(row["shares"])
                    return False, 0, 0, 0

                cur.execute(
                    """INSERT INTO pps_shares
                       (work_hash, address, token_id, ticker, anchor_height, share_target, full_target, reward, credit, is_solution, source, created_at, share_diff)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        work_hash, address, token_id, ticker, anchor_height,
                        f"{share_target:064x}", f"{full_target:064x}", str(reward), str(credit),
                        1 if is_solution else 0, source, now, share_diff,
                    ),
                )
                # B2/B3: Shares accrue estimated in-round credit immediately; withdrawable pending & earned
                # are credited strictly when pool claims confirm on-chain (100% solvent & withholding-resistant).
                row = cur.execute(
                    "SELECT earned, paid, pending, shares, estimated FROM pps_balances WHERE address = ? AND token_id = ?",
                    (address, token_id),
                ).fetchone()
                if row:
                    cur_earned = int(row["earned"])
                    cur_pending = int(row["pending"])
                    new_est = int(row["estimated"] or 0) + credit
                    new_shares = int(row["shares"]) + 1
                    cur.execute(
                        """UPDATE pps_balances
                           SET ticker = ?, divisibility = ?, estimated = ?, shares = ?, updated_at = ?
                           WHERE address = ? AND token_id = ?""",
                        (ticker, divisibility, str(new_est), new_shares, now, address, token_id),
                    )
                else:
                    cur_earned = 0
                    cur_pending = 0
                    new_est = credit
                    new_shares = 1
                    cur.execute(
                        """INSERT INTO pps_balances
                           (address, token_id, ticker, divisibility, earned, paid, pending, estimated, shares, updated_at)
                           VALUES (?, ?, ?, ?, '0', '0', '0', ?, 1, ?)""",
                        (address, token_id, ticker, divisibility, str(new_est), now),
                    )

                if is_solution and solution_payload is not None:
                    cur.execute(
                        """INSERT OR IGNORE INTO pps_pool_solutions
                           (work_hash, token_id, ticker, anchor_height, claim_by_height, payload_json, status, reward, distributed, broadcast_at, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, 0, 0, ?, ?)""",
                        (work_hash, token_id, ticker, anchor_height, claim_by_height, json.dumps(solution_payload), str(reward), now, now),
                    )
                cur.execute("COMMIT")
                return True, cur_pending, cur_earned, new_shares
            except Exception:
                cur.execute("ROLLBACK")
                raise

    def begin_withdrawal(
        self, address: str, token_id: int, min_payout: int, requested_amount: int | None = None
    ) -> tuple[int, int, str, int]:
        """Atomically check threshold, debit pending, and create a pending payout row.

        Returns (payout_id, amount, ticker, divisibility) or raises ValueError.
        """
        with self._lock:
            now = int(time.time())
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute(
                    "SELECT ticker, divisibility, paid, pending FROM pps_balances WHERE address = ? AND token_id = ?",
                    (address, token_id),
                ).fetchone()
                if not row:
                    cur.execute("ROLLBACK")
                    raise ValueError("No PPS balance found for this address and token.")
                pending = int(row["pending"])
                paid = int(row["paid"])
                ticker = str(row["ticker"])
                divisibility = int(row["divisibility"])
                amount = pending if requested_amount is None else int(requested_amount)
                if amount <= 0 or amount > pending:
                    cur.execute("ROLLBACK")
                    raise ValueError("Insufficient pending PPS balance.")
                if amount < min_payout:
                    cur.execute("ROLLBACK")
                    raise ValueError(f"Minimum withdrawal for {ticker} is {min_payout / (10 ** divisibility):g} {ticker}.")
                # Ensure no concurrent pending payout for the same address+token
                inflight = cur.execute(
                    "SELECT 1 FROM pps_payouts WHERE address = ? AND token_id = ? AND status = 'pending'",
                    (address, token_id),
                ).fetchone()
                if inflight:
                    cur.execute("ROLLBACK")
                    raise ValueError("A withdrawal is already in progress for this address and token.")

                new_pending = pending - amount
                new_paid = paid + amount
                cur.execute(
                    "UPDATE pps_balances SET pending = ?, paid = ?, updated_at = ? WHERE address = ? AND token_id = ?",
                    (str(new_pending), str(new_paid), now, address, token_id),
                )
                cur.execute(
                    """INSERT INTO pps_payouts (address, token_id, ticker, amount, status, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'pending', ?, ?)""",
                    (address, token_id, ticker, str(amount), now, now),
                )
                payout_id = int(cur.lastrowid)
                cur.execute("COMMIT")
                return payout_id, amount, ticker, divisibility
            except Exception:
                try:
                    cur.execute("ROLLBACK")
                except Exception:
                    pass
                raise

    def complete_withdrawal(self, payout_id: int, txid: str) -> None:
        with self._lock:
            now = int(time.time())
            self.conn.execute(
                "UPDATE pps_payouts SET status = 'sent', txid = ?, updated_at = ? WHERE id = ?",
                (txid, now, payout_id),
            )

    def rollback_withdrawal(self, payout_id: int, address: str, token_id: int, amount: int, error: str) -> None:
        with self._lock:
            now = int(time.time())
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute(
                    "SELECT paid, pending FROM pps_balances WHERE address = ? AND token_id = ?",
                    (address, token_id),
                ).fetchone()
                if row:
                    new_pending = int(row["pending"]) + amount
                    new_paid = max(0, int(row["paid"]) - amount)
                    cur.execute(
                        "UPDATE pps_balances SET pending = ?, paid = ?, updated_at = ? WHERE address = ? AND token_id = ?",
                        (str(new_pending), str(new_paid), now, address, token_id),
                    )
                cur.execute(
                    "UPDATE pps_payouts SET status = 'failed', error = ?, updated_at = ? WHERE id = ?",
                    (error[:300], now, payout_id),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise


    def create_reservation(
        self,
        *,
        res_id: str,
        payout_id: int,
        address: str,
        token_id: int,
        ticker: str,
        divisibility: int,
        amount: int,
        unsigned_tx_hex: str,
        meta: dict[str, Any],
        expires_at: int,
    ) -> None:
        with self._lock:
            now = int(time.time())
            self.conn.execute(
                """INSERT INTO pps_withdraw_reservations
                   (id, payout_id, address, token_id, ticker, divisibility, amount, unsigned_tx_hex, meta_json, status, expires_at, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (res_id, payout_id, address, token_id, ticker, divisibility, str(amount), unsigned_tx_hex, json.dumps(meta), expires_at, now),
            )

    def get_reservation(self, res_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self.conn.execute(
                "SELECT * FROM pps_withdraw_reservations WHERE id = ?", (res_id,)
            ).fetchone()
            if not r:
                return None
            return {
                "id": str(r["id"]),
                "payout_id": int(r["payout_id"]),
                "address": str(r["address"]),
                "token_id": int(r["token_id"]),
                "ticker": str(r["ticker"]),
                "divisibility": int(r["divisibility"]),
                "amount": int(r["amount"]),
                "unsigned_tx_hex": str(r["unsigned_tx_hex"]),
                "meta": json.loads(r["meta_json"]),
                "status": str(r["status"]),
                "expires_at": int(r["expires_at"]),
                "created_at": int(r["created_at"]),
            }

    def mark_reservation_status(self, res_id: str, status: str) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE pps_withdraw_reservations SET status = ? WHERE id = ?", (status, res_id)
            )

    def list_expired_reservations(self, now: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            ts = int(time.time()) if now is None else now
            rows = self.conn.execute(
                "SELECT id, payout_id, address, token_id, amount, meta_json FROM pps_withdraw_reservations WHERE status = 'pending' AND expires_at <= ?",
                (ts,),
            ).fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "payout_id": int(r["payout_id"]),
                    "address": str(r["address"]),
                    "token_id": int(r["token_id"]),
                    "amount": int(r["amount"]),
                    "meta": json.loads(r["meta_json"]),
                }
                for r in rows
            ]

    def list_active_reserved_outpoints(self) -> set[str]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT meta_json FROM pps_withdraw_reservations WHERE status = 'pending'"
            ).fetchall()
            out: set[str] = set()
            for r in rows:
                m = json.loads(r["meta_json"])
                for u in m.get("pool_inputs") or []:
                    out.add(f"{u['txid']}:{u['vout']}")
            return out

    def count_recent_claimed_solutions(self, token_id: int, since_sec: int = 600) -> int:
        with self._lock:
            cutoff = int(time.time()) - since_sec
            return int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM pps_pool_solutions WHERE token_id = ? AND status IN ('broadcast', 'claimed') AND updated_at >= ?",
                    (token_id, cutoff),
                ).fetchone()[0]
            )

    def miner_summary(self, address: str, token_meta_fn: Callable[[int], dict | None]) -> dict:
        with self._lock:
            rows = self.conn.execute(
                "SELECT token_id, ticker, divisibility, earned, paid, pending, estimated, shares, updated_at FROM pps_balances WHERE address = ? ORDER BY token_id ASC",
                (address,),
            ).fetchall()
            balances = []
            for r in rows:
                tid = int(r["token_id"])
                div = int(r["divisibility"])
                meta = token_meta_fn(tid)
                per_claim = int(meta.get("per_claim", 0)) if meta else 0
                mp = min_payout_for_token(tid, div, per_claim)
                pending = int(r["pending"])
                balances.append({
                    "tokenId": tid,
                    "ticker": str(r["ticker"]),
                    "divisibility": div,
                    "earned": str(r["earned"]),
                    "paid": str(r["paid"]),
                    "pending": str(pending),
                    "estimatedPending": str(int(r["estimated"] or 0)),
                    "shares": int(r["shares"]),
                    "minPayout": str(mp),
                    "canWithdraw": pending >= mp,
                    "updatedAt": int(r["updated_at"]),
                })
            payouts = [
                {
                    "id": int(p["id"]),
                    "tokenId": int(p["token_id"]),
                    "ticker": str(p["ticker"]),
                    "amount": str(p["amount"]),
                    "status": str(p["status"]),
                    "txid": p["txid"],
                    "error": p["error"],
                    "createdAt": int(p["created_at"]),
                }
                for p in self.conn.execute(
                    "SELECT id, token_id, ticker, amount, status, txid, error, created_at FROM pps_payouts WHERE address = ? ORDER BY id DESC LIMIT 20",
                    (address,),
                ).fetchall()
            ]
            return {"balances": balances, "recentPayouts": payouts}

    def list_queued_solutions(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, work_hash, token_id, ticker, anchor_height, claim_by_height, payload_json, status FROM pps_pool_solutions WHERE status = 'queued' ORDER BY anchor_height ASC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "work_hash": str(r["work_hash"]),
                    "token_id": int(r["token_id"]),
                    "ticker": str(r["ticker"]),
                    "anchor_height": int(r["anchor_height"]),
                    "claim_by_height": int(r["claim_by_height"]),
                    "payload": json.loads(r["payload_json"]),
                }
                for r in rows
            ]

    def get_solution(self, sol_id: int) -> dict | None:
        with self._lock:
            r = self.conn.execute(
                "SELECT id, work_hash, token_id, ticker, anchor_height, claim_by_height, status, claim_txid FROM pps_pool_solutions WHERE id = ?",
                (sol_id,),
            ).fetchone()
            if not r:
                return None
            return {
                "id": int(r["id"]),
                "work_hash": str(r["work_hash"]),
                "token_id": int(r["token_id"]),
                "ticker": str(r["ticker"]),
                "anchor_height": int(r["anchor_height"]),
                "claim_by_height": int(r["claim_by_height"]),
                "status": str(r["status"]),
                "claim_txid": r["claim_txid"],
            }

    def mark_solution(self, sol_id: int, status: str, claim_txid: str | None = None, error: str | None = None) -> None:
        with self._lock:
            now = int(time.time())
            bcast = now if status == "broadcast" else None
            self.conn.execute(
                "UPDATE pps_pool_solutions SET status = ?, claim_txid = COALESCE(?, claim_txid), error = ?, broadcast_at = COALESCE(?, broadcast_at), updated_at = ? WHERE id = ?",
                (status, claim_txid, (error or "")[:300] or None, bcast, now, sol_id),
            )

    def get_balance(self, address: str, token_id: int) -> dict | None:
        with self._lock:
            r = self.conn.execute(
                "SELECT token_id, ticker, divisibility, earned, paid, pending, estimated, shares FROM pps_balances WHERE address = ? AND token_id = ?",
                (address, token_id),
            ).fetchone()
            if not r:
                return None
            return {
                "token_id": int(r["token_id"]),
                "ticker": str(r["ticker"]),
                "divisibility": int(r["divisibility"]),
                "earned": int(r["earned"]),
                "paid": int(r["paid"]),
                "pending": int(r["pending"]),
                "estimated": int(r["estimated"] or 0),
                "shares": int(r["shares"]),
            }

    def list_broadcast_solutions(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, work_hash, token_id, ticker, anchor_height, claim_by_height, payload_json, status, claim_txid, reward, distributed, broadcast_at FROM pps_pool_solutions WHERE status = 'broadcast' ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "id": int(r["id"]),
                    "work_hash": str(r["work_hash"]),
                    "token_id": int(r["token_id"]),
                    "ticker": str(r["ticker"]),
                    "anchor_height": int(r["anchor_height"]),
                    "claim_by_height": int(r["claim_by_height"]),
                    "payload": json.loads(r["payload_json"]),
                    "status": str(r["status"]),
                    "claim_txid": r["claim_txid"],
                    "reward": int(r["reward"] or 0),
                    "distributed": int(r["distributed"] or 0),
                    "broadcast_at": int(r["broadcast_at"] or 0),
                })
            return out

    def distribute_confirmed_claim(self, sol_id: int, reward: int, fee_bps: int = PPS_FEE_BPS, window_mult: float = 2.0) -> dict[str, int]:
        """Atomically distribute 98% of a confirmed pool claim across recent difficulty-weighted shares (PPLNS).

        Idempotent: guarded by distributed = 0 on pps_pool_solutions. Guarantees sum(payouts) <= net_reward,
        so the pool is 100% solvent by construction and immune to block-withholding attacks (B2/B3).
        """
        with self._lock:
            now = int(time.time())
            cur = self.conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                sol = cur.execute(
                    "SELECT id, token_id, ticker, reward, distributed FROM pps_pool_solutions WHERE id = ?",
                    (sol_id,),
                ).fetchone()
                if not sol or int(sol["distributed"] or 0) != 0:
                    cur.execute("ROLLBACK")
                    return {}
                tid = int(sol["token_id"])
                ticker = str(sol["ticker"])
                actual_reward = int(reward) if int(reward) > 0 else int(sol["reward"] or 0)
                net_reward = (actual_reward * (10_000 - int(fee_bps))) // 10_000
                if net_reward <= 0:
                    cur.execute(
                        "UPDATE pps_pool_solutions SET status = 'claimed', distributed = 1, reward = ?, updated_at = ? WHERE id = ?",
                        (str(actual_reward), now, sol_id),
                    )
                    cur.execute("COMMIT")
                    return {}

                rows = cur.execute(
                    "SELECT address, share_target, full_target, share_diff FROM pps_shares WHERE token_id = ? ORDER BY id DESC LIMIT 20000",
                    (tid,),
                ).fetchall()
                weights: dict[str, int] = {}
                if rows:
                    first_ft = int(rows[0]["full_target"], 16)
                    net_diff = float(d.DIFF1_TARGET) / float(max(first_ft, 1))
                    cap_diff = max(net_diff * window_mult, 1e-12)
                    acc_diff = 0.0
                    for r in rows:
                        sd = float(r["share_diff"] or 0.0)
                        if sd <= 0.0:
                            st_i = int(r["share_target"], 16)
                            sd = float(d.DIFF1_TARGET) / float(max(st_i, 1))
                        take = min(sd, max(0.0, cap_diff - acc_diff))
                        if take <= 0.0:
                            break
                        w_int = max(1, int(round(take * 1_000_000_000)))
                        addr = str(r["address"])
                        weights[addr] = weights.get(addr, 0) + w_int
                        acc_diff += take
                        if acc_diff >= cap_diff:
                            break

                total_w = sum(weights.values())
                payouts: dict[str, int] = {}
                if total_w > 0:
                    distributed_sum = 0
                    for addr, w in weights.items():
                        amt = (net_reward * w) // total_w
                        if amt > 0:
                            payouts[addr] = amt
                            distributed_sum += amt
                    rem = net_reward - distributed_sum
                    if rem > 0 and weights:
                        top_addr = max(weights.items(), key=lambda kv: kv[1])[0]
                        payouts[top_addr] = payouts.get(top_addr, 0) + rem

                    for addr, amt in payouts.items():
                        bal = cur.execute(
                            "SELECT divisibility, earned, pending, estimated FROM pps_balances WHERE address = ? AND token_id = ?",
                            (addr, tid),
                        ).fetchone()
                        if bal:
                            new_earned = int(bal["earned"]) + amt
                            new_pending = int(bal["pending"]) + amt
                            new_est = max(0, int(bal["estimated"] or 0) - amt)
                            cur.execute(
                                "UPDATE pps_balances SET earned = ?, pending = ?, estimated = ?, updated_at = ? WHERE address = ? AND token_id = ?",
                                (str(new_earned), str(new_pending), str(new_est), now, addr, tid),
                            )
                        else:
                            cur.execute(
                                "INSERT INTO pps_balances (address, token_id, ticker, divisibility, earned, paid, pending, estimated, shares, updated_at) VALUES (?, ?, ?, 8, ?, '0', ?, '0', 0, ?)",
                                (addr, tid, ticker, str(amt), str(amt), now),
                            )

                cur.execute(
                    "UPDATE pps_pool_solutions SET status = 'claimed', distributed = 1, reward = ?, error = NULL, updated_at = ? WHERE id = ?",
                    (str(actual_reward), now, sol_id),
                )
                cur.execute("COMMIT")
                return payouts
            except Exception:
                cur.execute("ROLLBACK")
                raise

    def stats(self) -> dict:
        with self._lock:
            now = int(time.time())
            total_shares = int(self.conn.execute("SELECT COUNT(*) FROM pps_shares").fetchone()[0])
            shares_24h = int(self.conn.execute("SELECT COUNT(*) FROM pps_shares WHERE created_at >= ?", (now - 86400,)).fetchone()[0])
            active_miners_10m = int(
                self.conn.execute("SELECT COUNT(DISTINCT address) FROM pps_shares WHERE created_at >= ?", (now - 600,)).fetchone()[0]
            )
            # Approximate PPS hashrate over last 10m from accepted share targets: sum(2^256 / (target+1)) / 600
            recent_targets = self.conn.execute(
                "SELECT share_target FROM pps_shares WHERE created_at >= ?", (now - 600,)
            ).fetchall()
            hashes_10m = 0.0
            two256 = float(1 << 256)
            for r in recent_targets:
                t = int(r["share_target"], 16)
                if t > 0:
                    hashes_10m += two256 / float(t + 1)
            pps_hashrate_10m = round(hashes_10m / 600.0)

            sol_counts = {
                str(r["status"]): int(r["c"])
                for r in self.conn.execute("SELECT status, COUNT(*) AS c FROM pps_pool_solutions GROUP BY status").fetchall()
            }
            bal_rows = self.conn.execute("SELECT token_id, ticker, divisibility, earned, paid, pending FROM pps_balances").fetchall()
            by_tok: dict[int, dict[str, Any]] = {}
            for r in bal_rows:
                tid = int(r["token_id"])
                acc = by_tok.setdefault(tid, {"tokenId": tid, "ticker": str(r["ticker"]), "divisibility": int(r["divisibility"]), "earned": 0, "paid": 0, "pending": 0})
                acc["earned"] += int(r["earned"])
                acc["paid"] += int(r["paid"])
                acc["pending"] += int(r["pending"])
            tokens_summary = [
                {**v, "earned": str(v["earned"]), "paid": str(v["paid"]), "pending": str(v["pending"])}
                for _, v in sorted(by_tok.items())
            ]
            return {
                "totalShares": total_shares,
                "shares24h": shares_24h,
                "activePpsMiners": active_miners_10m,
                "ppsHashrate10m": pps_hashrate_10m,
                "queuedSolutions": sol_counts.get("queued", 0),
                "claimedSolutions": sol_counts.get("claimed", 0),
                "expiredSolutions": sol_counts.get("expired", 0),
                "tokens": tokens_summary,
            }


# ---------- TDE client helper (for pool wallet UTXOs & deployed tokens) ----------

class TdeClient:
    def __init__(self, base_url: str | None = None, api_key: str | None = None):
        self.base_url = (base_url or os.environ.get("TDE_API") or "http://127.0.0.1:8787/v1").rstrip("/")
        self.api_key = api_key or os.environ.get("TDE_API_KEY") or ""

    def get(self, path: str, timeout: float = 8.0) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        req = urllib.request.Request(url)
        if self.api_key:
            req.add_header("x-api-key", self.api_key)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)


# ---------- PPS Engine (ties wallet, DB, verification, claiming & payouts together) ----------

class PpsEngine:
    def __init__(
        self,
        *,
        network: str,
        wallet_path: str,
        db_path: str,
        node_call: Callable[..., Any] | None = None,
        get_tip: Callable[[], dict | None] | None = None,
        get_token_info: Callable[[int | str], dict | None] | None = None,
        tde_client: TdeClient | None = None,
        launch_height: int | None = None,
        fee_bps: int = PPS_FEE_BPS,
    ):
        self.network = network
        self.wallet = PpsWallet(wallet_path, network)
        self.store = PpsStore(db_path)
        self.node_call = node_call
        self.get_tip = get_tip
        self.get_token_info = get_token_info
        self.tde = tde_client or TdeClient()
        self.launch_height = launch_height if launch_height is not None else (ref.MAINNET_LAUNCH if network == "mainnet" else 0)
        self.fee_bps = fee_bps
        self._payout_lock = asyncio.Lock()
        self._spent_outpoints: dict[str, float] = {}  # outpoint -> monotonic spend time (prevents mempool double-spend)
        self.withdraw_gas_koinu: int = PPS_WITHDRAW_GAS_KOINU
        self._claim_preps: dict[str, dict[str, Any]] = {}
        self._en1_leases: dict[str, tuple[str, int, float]] = {}
        self._lease_lock = threading.Lock()
        self._withdraw_quotes: dict[str, dict[str, Any]] = {}  # prep_id -> prepared sponsored claim
        self._prepare_history: dict[str, list[float]] = {}  # address -> recent prepare timestamps
        self._cancel_cooldown: dict[str, float] = {}  # address -> last cancel timestamp

    def _anchor_window(self) -> int:
        return ref.PARAMS.get(self.network, ref.PARAMS["mainnet"])["anchor_window"]

    def _token_meta(self, token_ref: int | str) -> dict | None:
        if self.get_token_info:
            return self.get_token_info(token_ref)
        if str(token_ref) in ("0", "WORK", "work"):
            p = ref.PARAMS.get(self.network, ref.PARAMS["mainnet"])
            return {
                "token_id": 0, "ticker": "WORK", "divisibility": 8,
                "reward": p["reward"], "per_claim": p["reward"],
                "full_target": ref.rounded(p["start_target"]),
                "bits": d.target_to_bits(ref.rounded(p["start_target"])),
                "claim_work": 0, "minted_out": False,
            }
        return None

    def _issue_en1_lease(self, en1_hex: str, address: str, token_id: int) -> None:
        now = time.time()
        with self._lease_lock:
            if len(self._en1_leases) >= PPS_EN1_LEASE_MAX:
                expired = [k for k, (_, _, exp) in self._en1_leases.items() if exp <= now]
                for k in expired:
                    self._en1_leases.pop(k, None)
                while len(self._en1_leases) >= PPS_EN1_LEASE_MAX:
                    self._en1_leases.pop(next(iter(self._en1_leases)), None)
            self._en1_leases[en1_hex] = (address, int(token_id), now + PPS_EN1_LEASE_TTL_SEC)

    def _verify_en1_lease(self, en1_hex: str, address: str, token_id: int) -> None:
        now = time.time()
        with self._lease_lock:
            lease = self._en1_leases.get(en1_hex)
            if not lease:
                raise ValueError("Invalid or unissued en1 — request a fresh job from /pps/job")
            l_addr, l_tid, exp = lease
            if exp <= now:
                self._en1_leases.pop(en1_hex, None)
                raise ValueError("Expired en1 lease — request a fresh job from /pps/job")
            if l_addr != address or l_tid != int(token_id):
                raise ValueError("en1 lease does not match address or tokenId")

    def make_browser_job(self, token_ref: int | str, miner_address: str | None = None, device: str = "cpu",
                         want_diff: float | None = None) -> dict:
        if miner_address:
            decode_address(miner_address, self.network)
        meta = self._token_meta(token_ref)
        if not meta:
            raise ValueError(f"Unknown DogePoW token: {token_ref}")
        tip = self.get_tip() if self.get_tip else None
        if not tip:
            raise RuntimeError("Chain tip unavailable")
        height = int(tip["height"])
        launched = height >= self.launch_height
        full_target = int(meta["full_target"])
        bits = int(meta["bits"])
        reward = int(meta["reward"])
        max_target = ref.PARAMS.get(self.network, ref.PARAMS["mainnet"])["max_target"]
        share_target = browser_share_target(full_target, reward, device=device, max_target=max_target, want_diff=want_diff)
        expected_credit = compute_pps_credit(reward, full_target, share_target, self.fee_bps)
        share_diff = float(d.DIFF1_TARGET) / float(max(share_target, 1))
        claim_work = int(meta.get("claim_work", 0) or 0)
        live = launched and not meta.get("minted_out", False) and claim_work == 0
        reason = None
        if not launched:
            reason = f"DogePoW launches at block {self.launch_height:,}"
        elif meta.get("minted_out"):
            reason = f"{meta['ticker']} is minted out"
        elif claim_work > 0:
            reason = f"PPS is only available for pure PoW tokens (claim_work = 0); use Solo mode for {meta['ticker']}"
        en1_hex = os.urandom(4).hex()
        if miner_address:
            self._issue_en1_lease(en1_hex, miner_address, int(meta["token_id"]))
        return {
            "en1": en1_hex,
            "tokenId": int(meta["token_id"]),
            "ticker": str(meta["ticker"]),
            "divisibility": int(meta.get("divisibility", 8)),
            "live": live,
            "launch": self.launch_height,
            "indexed": height,
            "anchorHeight": height,
            "anchorHash": str(tip["hash"]).lower(),
            "anchorTime": int(tip["time"]),
            "bits": bits,
            "targetHex": f"{share_target:064x}",
            "shareTargetHex": f"{share_target:064x}",
            "fullTargetHex": f"{full_target:064x}",
            "shareDifficulty": share_diff,
            "poolAddress": self.wallet.address,
            "poolHash160": self.wallet.hash160.hex(),
            "reward": str(reward),
            "expectedCreditPerShare": str(expected_credit),
            "feePercent": self.fee_bps / 100.0,
            "claimWork": str(meta.get("claim_work", 0)),
            "benchmark": not live,
            "reason": reason,
            "blocksToLaunch": max(0, self.launch_height - height),
        }

    def verify_and_record_share(
        self,
        *,
        address: str,
        token_id: int,
        anchor_height: int,
        anchor_hash: str,
        anchor_time: int,
        version: int,
        ntime: int,
        en1: bytes,
        en2: bytes,
        nonce: int,
        bits: int,
        share_target: int,
        source: str = "browser",
        allow_prelaunch: bool = False,
        verify_anchor_fn: Callable[[int], dict | None] | None = None,
    ) -> dict:
        """Cryptographically verify a PPS share hashed to the pool wallet, deduplicate, and record."""
        decode_address(address, self.network)
        meta = self._token_meta(token_id)
        if not meta:
            raise ValueError(f"Unknown token_id {token_id}")
        if meta.get("minted_out"):
            raise ValueError(f"{meta['ticker']} is minted out")
        if int(meta.get("claim_work", 0) or 0) > 0:
            raise ValueError(f"PPS is only available for pure PoW tokens (claim_work = 0); use Solo mode for {meta['ticker']}")
        if source == "browser":
            self._verify_en1_lease(en1.hex(), address, token_id)
        if share_target <= 0 or share_target > ((1 << 256) - 1):
            raise ValueError("Invalid share target")
        tip = self.get_tip() if self.get_tip else None
        tip_height = int(tip["height"]) if tip else anchor_height
        if not allow_prelaunch and anchor_height < self.launch_height:
            raise ValueError(f"DogePoW has not launched yet (launches at block {self.launch_height:,})")
        window = self._anchor_window()
        if anchor_height > tip_height or tip_height - anchor_height > window:
            raise ValueError("Anchor height is outside the valid window")
        if len(en1) != 4 or len(en2) != 4:
            raise ValueError("Invalid extranonce length")
        if not d.version_ok(version):
            raise ValueError("Invalid header version")
        if not (anchor_time <= ntime <= anchor_time + ref.TIME_WINDOW):
            raise ValueError("Header timestamp outside valid window")

        # Verify merkle root binds to POOL wallet address (not the miner's address)
        if token_id == 0:
            root = d.sha256d(d.preimage(self.network, self.wallet.script_type, self.wallet.hash160, en1, en2))
        else:
            root = d.token_merkle_root(token_id, self.network, self.wallet.script_type, self.wallet.hash160, en1, en2)

        prev_internal = bytes.fromhex(anchor_hash)[::-1]
        hdr = d.header(version, prev_internal, root, ntime, bits, nonce)
        h = d.work_hash(hdr)
        work_hash_hex = d.sha256d(hdr)[::-1].hex()

        full_target = int(meta["full_target"])
        expected_bits = int(meta["bits"])
        if bits != expected_bits:
            raise ValueError(f"Stale or invalid bits (expected {expected_bits:08x}, got {bits:08x})")
        if h > share_target and h > full_target:
            raise ValueError("Share does not meet share difficulty target")

        # B5: Only verify anchor block via node/cache AFTER PoW passes (pure CPU first!)
        if verify_anchor_fn is not None:
            blk = verify_anchor_fn(anchor_height)
            if not blk:
                raise ValueError("Could not verify anchor block on chain")
            if str(blk["hash"]).lower() != anchor_hash.lower():
                raise ValueError("Anchor hash does not match chain")
            blk_time = int(blk["time"])
            if not (blk_time <= ntime <= blk_time + 7200):
                raise ValueError("Share timestamp outside anchor time window")

        reward = int(meta["reward"])
        credit = compute_pps_credit(reward, full_target, share_target, self.fee_bps)
        is_solution = h <= full_target
        sol_payload = None
        if is_solution:
            if token_id == 0:
                op = d.op_return(d.claim_section(1, version, anchor_height, ntime, en1, en2, nonce))
            else:
                op = d.op_return(d.token_claim_section(token_id, 1, version, anchor_height, ntime, en1, en2, nonce))
            sol_payload = {
                "token_id": token_id,
                "ticker": str(meta["ticker"]),
                "address": self.wallet.address,
                "anchor_height": anchor_height,
                "anchor_hash": anchor_hash.lower(),
                "version": f"{version:08x}",
                "time": ntime,
                "en1": en1.hex(),
                "en2": en2.hex(),
                "nonce": nonce,
                "bits": f"{bits:08x}",
                "work_hash": work_hash_hex,
                "op_return_hex": op.hex(),
                "payout_script_hex": self.wallet.script_pubkey().hex(),
            }

        accepted, pending, earned, shares = self.store.record_share(
            work_hash=work_hash_hex,
            address=address,
            token_id=token_id,
            ticker=str(meta["ticker"]),
            divisibility=int(meta.get("divisibility", 8)),
            anchor_height=anchor_height,
            share_target=share_target,
            full_target=full_target,
            reward=reward,
            credit=credit,
            is_solution=is_solution,
            source=source,
            solution_payload=sol_payload,
            claim_by_height=anchor_height + window,
        )
        if not accepted:
            raise ValueError("Duplicate share")
        return {
            "accepted": True,
            "workHash": work_hash_hex,
            "tokenId": token_id,
            "ticker": str(meta["ticker"]),
            "divisibility": int(meta.get("divisibility", 8)),
            "credit": str(credit),
            "pendingBalance": str(pending),
            "estimatedPending": str((self.store.get_balance(address, token_id) or {}).get("estimated", 0)),
            "totalEarned": str(earned),
            "shares": shares,
            "hitBlock": is_solution,
        }

    # ---------- Pool UTXO lookup, auto-claim, and on-chain EDICT payouts ----------

    def _prune_spent(self) -> None:
        cutoff = time.monotonic() - 1800.0
        stale = [k for k, ts in self._spent_outpoints.items() if ts < cutoff]
        for k in stale:
            self._spent_outpoints.pop(k, None)

    def _mark_spent(self, utxos: list[dict]) -> None:
        now_m = time.monotonic()
        for u in utxos:
            self._spent_outpoints[f"{u['txid']}:{u['vout']}"] = now_m

    @staticmethod
    def _estimate_fee(num_inputs: int, num_outputs: int, op_return_len: int) -> int:
        # Dogecoin Core default min relay fee is 0.01 DOGE / kB (1,000,000 koinu / kB).
        est_bytes = 10 + 148 * num_inputs + 34 * num_outputs + (op_return_len + 12)
        return max(DEFAULT_FEE_KOINU, ((est_bytes + 999) // 1000) * 1_000_000 + 200_000)

    def _pool_utxos(self) -> tuple[list[dict], dict[int, list[dict]]]:
        """Return (plain_doge_utxos, token_utxos_by_id) for the pool hot wallet via TDE.

        Fails closed if the DogePoW asset lookup fails so we NEVER accidentally spend a WORK or
        deployed-token UTXO as a plain DOGE fee input.
        """
        self._prune_spent()
        reserved_ops = self.store.list_active_reserved_outpoints()
        plain: list[dict] = []
        by_tok: dict[int, list[dict]] = {}
        assets = self.tde.get(f"/wallet/{self.wallet.address}/spendable-utxos?limit=200")
        utxo_list = assets if isinstance(assets, list) else assets.get("utxos") or assets.get("list") or []
        dp = self.tde.get(f"/dogepow/address/{self.wallet.address}")
        if not isinstance(dp, dict):
            raise RuntimeError("Invalid DogePoW balance response from indexer")

        outpoint_tokens: dict[str, set[int]] = {}
        asset_outpoints: set[str] = set()
        # WORK coins
        for c in (dp.get("coins") or []):
            op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
            if not op:
                continue
            txid, vout_s = op.split(":")
            amt = int(c.get("amount", 0))
            if amt > 0:
                asset_outpoints.add(op)
                outpoint_tokens.setdefault(op, set()).add(0)
                if op not in self._spent_outpoints and op not in reserved_ops:
                    by_tok.setdefault(0, []).append({"txid": txid, "vout": int(vout_s), "amount": amt, "satoshis": int(c.get("coinValue", DUST_KOINU)), "outpoint": op})
        # Deployed token coins
        for t in (dp.get("tokens") or []):
            tid = int(t.get("id", 0))
            if tid <= 0:
                continue
            for c in (t.get("coins") or []):
                op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
                if not op:
                    continue
                txid, vout_s = op.split(":")
                amt = int(c.get("amount", 0))
                if amt > 0:
                    asset_outpoints.add(op)
                    outpoint_tokens.setdefault(op, set()).add(tid)
                    if op not in self._spent_outpoints and op not in reserved_ops:
                        by_tok.setdefault(tid, []).append({"txid": txid, "vout": int(vout_s), "amount": amt, "satoshis": int(c.get("coinValue", DUST_KOINU)), "outpoint": op})
        # LP outpoints must never be treated as plain DOGE fee inputs
        for lp in (dp.get("lp") or dp.get("lpPositions") or []):
            for c in (lp.get("coins") or []):
                op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
                if op and int(c.get("amount", 0)) > 0:
                    asset_outpoints.add(op)
        # Tag multi-asset UTXOs and sort single-asset UTXOs first
        for tid, lst in by_tok.items():
            for u in lst:
                u["has_other_token"] = len(outpoint_tokens.get(u["outpoint"], set()) - {tid}) > 0
            lst.sort(key=lambda x: (1 if x["has_other_token"] else 0, -x["amount"]))

        for u in utxo_list:
            txid = u.get("txid")
            vout = u.get("vout")
            sats = int(u.get("satoshis") or u.get("value") or 0)
            if not txid or vout is None or sats <= 0:
                continue
            op = f"{txid}:{vout}"
            has_other = any(u.get(k) for k in ("inscriptions", "dunes", "drc20", "dalkanes", "datomicals", "bones", "work"))
            if op in asset_outpoints or op in self._spent_outpoints or op in reserved_ops or has_other:
                continue
            plain.append({"txid": txid, "vout": int(vout), "satoshis": sats, "outpoint": op})
        plain.sort(key=lambda x: x["satoshis"], reverse=True)
        return plain, by_tok

    def auto_claim_queued_solutions(self) -> int:
        """Attempt to claim queued pool full-difficulty solutions using the pool hot wallet."""
        if not self.node_call:
            return 0
        tip = self.get_tip() if self.get_tip else None
        tip_height = int(tip["height"]) if tip else 0
        queued = self.store.list_queued_solutions(limit=10)
        if not queued:
            return 0
        try:
            plain, _ = self._pool_utxos()
        except Exception:
            return 0
        claimed = 0
        spk = self.wallet.script_pubkey()
        for sol in queued:
            if tip_height and tip_height >= sol["claim_by_height"]:
                self.store.mark_solution(sol["id"], "expired", error="Anchor window expired before claim")
                continue
            op_ret = bytes.fromhex(sol["payload"]["op_return_hex"])
            selected: list[dict] = []
            total_in = 0
            fee = DEFAULT_FEE_KOINU
            for u in plain:
                selected.append(u)
                total_in += u["satoshis"]
                fee = self._estimate_fee(len(selected), 2, len(op_ret))
                if total_in >= DUST_KOINU + fee:
                    break
            if total_in < DUST_KOINU + fee:
                self.store.mark_solution(
                    sol["id"],
                    "queued",
                    error="Awaiting claim gas (0 DOGE in pool wallet — any miner can sponsor or withdraw to fund)",
                )
                break
            outputs: list[tuple[int, bytes]] = [(0, op_ret), (DUST_KOINU, spk)]
            change = total_in - DUST_KOINU - fee
            if change >= DUST_KOINU:
                outputs.append((change, spk))
            inputs = [(u["txid"], u["vout"], spk) for u in selected]
            raw_tx = self.wallet.sign_tx(inputs, outputs)
            try:
                txid = self.node_call("sendrawtransaction", raw_tx.hex())
                self.store.mark_solution(sol["id"], "broadcast", claim_txid=txid)
                self._mark_spent(selected)
                for u in selected:
                    plain.remove(u)
                claimed += 1
            except Exception as ex:
                self.store.mark_solution(sol["id"], "queued", error=str(ex)[:200])
                break
        return claimed


    def reconcile_broadcast_claims(self) -> tuple[int, int]:
        """Check broadcast pool claim txs on-chain: distribute confirmed rewards (B2/B3) and re-queue dropped txs (B7)."""
        if not self.node_call:
            return 0, 0
        bcast = self.store.list_broadcast_solutions(limit=50)
        if not bcast:
            return 0, 0
        tip = self.get_tip() if self.get_tip else None
        tip_height = int(tip["height"]) if tip else 0
        now = int(time.time())
        confirmed_cnt = 0
        requeued_cnt = 0
        for sol in bcast:
            txid = sol.get("claim_txid")
            if not txid:
                continue
            try:
                tx_info = self.node_call("getrawtransaction", txid, True)
                confs = int(tx_info.get("confirmations", 0)) if isinstance(tx_info, dict) else 0
                if confs >= 1:
                    self.store.distribute_confirmed_claim(sol["id"], sol["reward"], self.fee_bps)
                    confirmed_cnt += 1
            except Exception:
                if sol["broadcast_at"] and (now - sol["broadcast_at"]) >= PPS_BROADCAST_TIMEOUT_SEC:
                    if tip_height and tip_height >= sol["claim_by_height"]:
                        self.store.mark_solution(sol["id"], "expired", error="Broadcast claim dropped and anchor window expired")
                    else:
                        self.store.mark_solution(sol["id"], "queued", error="Broadcast claim dropped from mempool — re-queued")
                        requeued_cnt += 1
        return confirmed_cnt, requeued_cnt

    def _tx_exists_in_mempool_or_chain(self, txid: str) -> bool:
        if not self.node_call:
            return False
        for method in ("getmempoolentry", "getrawtransaction"):
            try:
                res = self.node_call(method, txid)
                if res:
                    return True
            except Exception:
                pass
        return False

    def _address_plain_utxos(self, address: str) -> list[dict]:
        """Return plain spendable DOGE UTXOs for any address, failing closed on asset lookup errors."""
        self._prune_spent()
        assets = self.tde.get(f"/wallet/{address}/spendable-utxos?limit=200")
        utxo_list = assets if isinstance(assets, list) else assets.get("utxos") or assets.get("list") or []
        dp = self.tde.get(f"/dogepow/address/{address}")
        if not isinstance(dp, dict):
            raise RuntimeError("Invalid DogePoW balance response from indexer")
        asset_outpoints: set[str] = set()
        for c in (dp.get("coins") or []):
            op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
            if op and int(c.get("amount", 0)) > 0:
                asset_outpoints.add(op)
        for t in (dp.get("tokens") or []):
            for c in (t.get("coins") or []):
                op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
                if op and int(c.get("amount", 0)) > 0:
                    asset_outpoints.add(op)
        for lp in (dp.get("lp") or dp.get("lpPositions") or []):
            for c in (lp.get("coins") or []):
                op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
                if op and int(c.get("amount", 0)) > 0:
                    asset_outpoints.add(op)
        plain: list[dict] = []
        for u in utxo_list:
            txid = u.get("txid")
            vout = u.get("vout")
            sats = int(u.get("satoshis") or u.get("value") or 0)
            if not txid or vout is None or sats <= 0:
                continue
            op = f"{txid}:{vout}"
            has_other = any(
                u.get(k) for k in ("inscriptions", "dunes", "drc20", "dalkanes", "datomicals", "bones", "work", "dogepow")
            )
            if op in asset_outpoints or op in self._spent_outpoints or has_other:
                continue
            plain.append({"txid": txid, "vout": int(vout), "satoshis": sats, "outpoint": op})
        plain.sort(key=lambda x: x["satoshis"], reverse=True)
        return plain

    def _get_prev_tx_bytes(self, txid: str) -> bytes:
        if not self.node_call:
            raise RuntimeError("Dogecoin node RPC is not connected")
        raw_hex = self.node_call("getrawtransaction", txid, False)
        if not isinstance(raw_hex, str) or not raw_hex:
            raise RuntimeError(f"Could not fetch previous transaction {txid}")
        return bytes.fromhex(raw_hex)

    def cleanup_expired_reservations(self) -> int:
        expired = self.store.list_expired_reservations()
        for r in expired:
            self.store.rollback_withdrawal(
                r["payout_id"], r["address"], r["token_id"], r["amount"], "Withdrawal signing window expired"
            )
            self.store.mark_reservation_status(r["id"], "expired")
        # Also prune stale claim preps (> 5 min)
        now_m = time.monotonic()
        stale_preps = [k for k, v in self._claim_preps.items() if now_m - v["created_m"] > PPS_RESERVATION_TTL_SEC]
        for k in stale_preps:
            self._claim_preps.pop(k, None)
        return len(expired)

    def _prune_withdraw_quotes(self) -> None:
        now = int(time.time())
        expired = [k for k, v in self._withdraw_quotes.items() if v["expires_at"] <= now]
        for k in expired:
            self._withdraw_quotes.pop(k, None)

    async def prepare_withdraw(
        self,
        address: str,
        token_id: int,
        requested_amount: int | None = None,
    ) -> dict:
        """Prepare a non-locking zero-operator-cost 2-party PSBT withdrawal quote (B9).

        Does NOT lock or deduct the miner's balance or pool UTXOs; atomic deduction happens ONLY in
        finalize_withdraw after the miner submits valid ECDSA signatures proving control of their UTXOs.
        """
        st, h160 = decode_address(address, self.network)
        meta = self._token_meta(token_id)
        div = int(meta.get("divisibility", 8)) if meta else 8
        per_claim = int(meta.get("per_claim", 0)) if meta else 0
        min_payout = min_payout_for_token(token_id, div, per_claim)

        async with self._payout_lock:
            self.cleanup_expired_reservations()
            self._prune_withdraw_quotes()
            bal = self.store.get_balance(address, token_id)
            if not bal or bal["pending"] < min_payout:
                raise ValueError(f"Confirmed withdrawable balance is below minimum payout ({min_payout})")
            amount = int(requested_amount) if requested_amount is not None else bal["pending"]
            if amount < min_payout or amount > bal["pending"]:
                raise ValueError(f"Requested amount must be between {min_payout} and {bal['pending']}")
            ticker = bal["ticker"]
            divisibility = bal["divisibility"]

            if not self.node_call:
                raise RuntimeError("Dogecoin node RPC is not connected for building payouts.")
            _, by_tok = await asyncio.to_thread(self._pool_utxos)
            tok_utxos = by_tok.get(token_id, [])
            sel_tok: list[dict] = []
            tok_in = 0
            tok_sats = 0
            for u in tok_utxos:
                sel_tok.append(u)
                tok_in += u["amount"]
                tok_sats += u["satoshis"]
                if tok_in >= amount:
                    break
            if tok_in < amount:
                pending_claims = self.list_pending_claims(token_id=token_id)
                if pending_claims["count"] > 0:
                    raise RuntimeError(
                        f"Pool has {pending_claims['count']} pending unclaimed {ticker} block(s). "
                        "Click 'Broadcast Pending Block' (~0.02 DOGE) to unlock them on-chain, then withdraw once confirmed."
                    )
                if self.store.count_recent_claimed_solutions(token_id) > 0:
                    raise RuntimeError(
                        f"Pool's recent {ticker} block claim is confirming (~1 min) — try withdrawing again shortly."
                    )
                raise RuntimeError(
                    f"Pool hot wallet does not have enough confirmed {ticker} yet — please try again shortly."
                )

            need_pool_change_out = (tok_in > amount) or any(u.get("has_other_token") for u in sel_tok)
            sections = [
                edict_section(1, amount) if token_id == 0 else d.token_edict_section(token_id, 1, amount)
            ]
            if need_pool_change_out:
                sections.append(pointer_section(2))
            op_ret = d.op_return(*sections)

            gas_koinu = max(0, int(self.withdraw_gas_koinu))
            pool_change_sats = DUST_KOINU if need_pool_change_out else 0
            pool_surplus = max(0, tok_sats - pool_change_sats)
            pool_gas_sats = gas_koinu + pool_surplus
            if 0 < pool_gas_sats < DUST_KOINU:
                pool_gas_sats = DUST_KOINU
            pool_deficit = max(0, pool_change_sats - tok_sats)

            miner_plain = await asyncio.to_thread(self._address_plain_utxos, address)
            base_out_cnt = 2 + (1 if need_pool_change_out else 0) + (1 if pool_gas_sats > 0 else 0)
            sel_miner: list[dict] = []
            miner_in = 0
            fee = self._estimate_fee(len(sel_tok) + 1, base_out_cnt + 1, len(op_ret))
            need_miner_sats = DUST_KOINU + (pool_gas_sats - pool_surplus) + pool_deficit + fee
            for u in miner_plain:
                sel_miner.append(u)
                miner_in += u["satoshis"]
                fee = self._estimate_fee(len(sel_tok) + len(sel_miner), base_out_cnt + 1, len(op_ret))
                need_miner_sats = DUST_KOINU + (pool_gas_sats - pool_surplus) + pool_deficit + fee
                if miner_in >= need_miner_sats:
                    break
            if miner_in < need_miner_sats:
                raise RuntimeError(
                    f"Your wallet needs at least {need_miner_sats / 1e8:.4f} spendable DOGE to cover the network fee and pool claim-gas contribution."
                )

            pool_spk = self.wallet.script_pubkey()
            dest_spk = payout_script(st, h160)
            outputs: list[tuple[int, bytes]] = [(0, op_ret), (DUST_KOINU, dest_spk)]
            if need_pool_change_out:
                outputs.append((pool_change_sats, pool_spk))
            if pool_gas_sats > 0:
                outputs.append((pool_gas_sats, pool_spk))

            total_in = tok_sats + miner_in
            total_non_change = sum(v for v, _ in outputs)
            fee_with_change = self._estimate_fee(len(sel_tok) + len(sel_miner), len(outputs) + 1, len(op_ret))
            miner_change = total_in - total_non_change - fee_with_change
            if miner_change >= DUST_KOINU:
                outputs.append((miner_change, dest_spk))
                final_fee = fee_with_change
            else:
                final_fee = total_in - total_non_change

            all_utxos = sel_tok + sel_miner
            tx_inputs = [(u["txid"], u["vout"]) for u in all_utxos]
            unsigned_tx = build_unsigned_tx(tx_inputs, outputs)
            prev_txs = [await asyncio.to_thread(self._get_prev_tx_bytes, u["txid"]) for u in all_utxos]
            psbt_bytes = build_psbt(unsigned_tx, prev_txs, [1] * len(all_utxos))

            res_id = uuid.uuid4().hex
            expires_at = int(time.time()) + PPS_QUOTE_TTL_SEC
            addr_quotes = [k for k, v in self._withdraw_quotes.items() if v["address"] == address]
            while len(addr_quotes) >= 5:
                self._withdraw_quotes.pop(addr_quotes.pop(0), None)
            while len(self._withdraw_quotes) >= 500:
                self._withdraw_quotes.pop(next(iter(self._withdraw_quotes)), None)
            self._withdraw_quotes[res_id] = {
                "id": res_id,
                "address": address,
                "token_id": token_id,
                "ticker": ticker,
                "divisibility": divisibility,
                "min_payout": min_payout,
                "amount": amount,
                "unsigned_tx_hex": unsigned_tx.hex(),
                "meta": {
                    "pool_inputs": [{"txid": u["txid"], "vout": u["vout"], "satoshis": u["satoshis"]} for u in sel_tok],
                    "miner_inputs": [{"txid": u["txid"], "vout": u["vout"], "satoshis": u["satoshis"]} for u in sel_miner],
                    "outputs": [[val, spk.hex()] for val, spk in outputs],
                    "miner_h160": h160.hex(),
                    "miner_spk": dest_spk.hex(),
                },
                "expires_at": expires_at,
            }
            return {
                "ok": True,
                "reservationId": res_id,
                "prepareId": res_id,
                "address": address,
                "tokenId": token_id,
                "ticker": ticker,
                "amount": str(amount),
                "divisibility": divisibility,
                "psbtHex": psbt_bytes.hex(),
                "inputsToSign": [{"index": len(sel_tok) + i, "sighashType": 1} for i in range(len(sel_miner))],
                "feeKoinu": final_fee,
                "poolGasKoinu": gas_koinu,
                "expiresAt": expires_at,
            }

    async def finalize_withdraw(self, reservation_id: str, signed_psbt_hex: str) -> dict:
        """Verify miner-signed PSBT byte-for-byte & signatures FIRST (B9), then atomically deduct balance, co-sign, and broadcast (B7)."""
        if not reservation_id or not signed_psbt_hex:
            raise ValueError("reservationId and psbtHex are required")
        async with self._payout_lock:
            self.cleanup_expired_reservations()
            self._prune_withdraw_quotes()
            quote = self._withdraw_quotes.get(reservation_id)
            if not quote:
                raise ValueError("Withdrawal quote not found or expired — please start the withdrawal again.")
            if int(time.time()) > quote["expires_at"]:
                self._withdraw_quotes.pop(reservation_id, None)
                raise RuntimeError("Withdrawal quote expired — please start the withdrawal again.")

            try:
                psbt_bytes = _decode_psbt_str(signed_psbt_hex)
                parsed_unsigned, input_maps = parse_psbt(psbt_bytes)
            except Exception as ex:
                raise ValueError(f"Invalid signed PSBT: {ex}") from ex

            if parsed_unsigned.hex() != quote["unsigned_tx_hex"]:
                raise ValueError("Signed PSBT transaction does not match prepared withdrawal — refusing to co-sign")

            meta = quote["meta"]
            pool_inputs = meta["pool_inputs"]
            miner_inputs = meta["miner_inputs"]
            outputs: list[tuple[int, bytes]] = [(int(v), bytes.fromhex(s)) for v, s in meta["outputs"]]
            pool_spk = self.wallet.script_pubkey()
            miner_spk = bytes.fromhex(meta["miner_spk"])
            miner_h160 = bytes.fromhex(meta["miner_h160"])

            all_inputs_with_spk: list[tuple[str, int, bytes]] = (
                [(u["txid"], int(u["vout"]), pool_spk) for u in pool_inputs]
                + [(u["txid"], int(u["vout"]), miner_spk) for u in miner_inputs]
            )
            if len(input_maps) != len(all_inputs_with_spk):
                raise ValueError("PSBT input count mismatch")

            script_sigs: list[bytes] = [b""] * len(all_inputs_with_spk)
            for m_idx in range(len(miner_inputs)):
                idx = len(pool_inputs) + m_idx
                sig, pub = extract_p2pkh_sig(input_maps[idx], miner_h160)
                sh = legacy_sighash_all(all_inputs_with_spk, outputs, idx)
                if not verify_ecdsa_der(pub, sh, sig[:-1]):
                    raise ValueError(f"Invalid miner ECDSA signature on input {idx}")
                script_sigs[idx] = _push_data(sig) + _push_data(pub)

            self._prune_spent()
            for u in pool_inputs:
                if f"{u['txid']}:{u['vout']}" in self._spent_outpoints:
                    self._withdraw_quotes.pop(reservation_id, None)
                    raise RuntimeError("Pool UTXO was just used by another withdrawal — please retry.")

            payout_id, amount, ticker, divisibility = self.store.begin_withdrawal(
                quote["address"], quote["token_id"], quote["min_payout"], quote["amount"]
            )

            for p_idx in range(len(pool_inputs)):
                sh = legacy_sighash_all(all_inputs_with_spk, outputs, p_idx)
                psig = sign_ecdsa_der(self.wallet._priv_int, sh) + b""
                script_sigs[p_idx] = _push_data(psig) + _push_data(self.wallet.pubkey)

            raw_tx = assemble_signed_tx(
                [(t, v) for t, v, _ in all_inputs_with_spk], script_sigs, outputs
            )
            expected_txid = d.sha256d(raw_tx)[::-1].hex()
            try:
                txid = await asyncio.to_thread(self.node_call, "sendrawtransaction", raw_tx.hex())
            except Exception as ex:
                if await asyncio.to_thread(self._tx_exists_in_mempool_or_chain, expected_txid):
                    txid = expected_txid
                else:
                    self.store.rollback_withdrawal(
                        payout_id, quote["address"], quote["token_id"], amount, f"Broadcast failed: {ex}"
                    )
                    raise RuntimeError(f"Broadcast failed: {ex}") from ex

            self._withdraw_quotes.pop(reservation_id, None)
            self._mark_spent(pool_inputs + miner_inputs)
            self.store.complete_withdrawal(payout_id, txid)
            return {
                "ok": True,
                "payoutId": payout_id,
                "txid": txid,
                "address": quote["address"],
                "tokenId": quote["token_id"],
                "ticker": ticker,
                "amount": str(amount),
                "divisibility": divisibility,
            }

    async def cancel_withdraw(self, reservation_id: str, address: str) -> dict:
        async with self._payout_lock:
            self._prune_withdraw_quotes()
            q = self._withdraw_quotes.get(reservation_id)
            if not q or q["address"] != address:
                return {"ok": True, "cancelled": False}
            self._withdraw_quotes.pop(reservation_id, None)
            return {"ok": True, "cancelled": True}

    def list_pending_claims(self, token_id: int | None = None) -> dict:
        tip = self.get_tip() if self.get_tip else None
        tip_height = int(tip["height"]) if tip else 0
        queued = self.store.list_queued_solutions(limit=50)
        active: list[dict[str, Any]] = []
        by_tok: dict[str, int] = {}
        for sol in queued:
            if tip_height and tip_height >= sol["claim_by_height"]:
                self.store.mark_solution(sol["id"], "expired", error="Anchor window expired before claim")
                continue
            by_tok[str(sol["token_id"])] = by_tok.get(str(sol["token_id"]), 0) + 1
            if token_id is not None and sol["token_id"] != token_id:
                continue
            active.append({
                "id": sol["id"],
                "tokenId": sol["token_id"],
                "ticker": sol["ticker"],
                "anchorHeight": sol["anchor_height"],
                "claimByHeight": sol["claim_by_height"],
                "opReturnHex": sol["payload"]["op_return_hex"],
            })
        return {"count": len(active), "byToken": by_tok, "claims": active}

    async def prepare_pending_claim(
        self,
        address: str,
        solution_id: int | None = None,
        token_id: int | None = None,
    ) -> dict:
        """Build an unsigned CLAIM PSBT funded by a miner (~0.02 DOGE) so 0-DOGE pools can unlock blocks."""
        st, h160 = decode_address(address, self.network)
        if st != d.SCRIPT_P2PKH:
            raise ValueError("Sponsoring a claim requires a standard P2PKH Dogecoin address")
        if not self.node_call:
            raise RuntimeError("Dogecoin node RPC is not connected")
        self.cleanup_expired_reservations()
        pending = self.list_pending_claims(token_id=token_id)["claims"]
        sol = None
        if solution_id is not None:
            for c in pending:
                if c["id"] == int(solution_id):
                    sol = c
                    break
            if not sol:
                raise ValueError("Pending pool block not found or already claimed")
        else:
            if not pending:
                raise ValueError("No pending pool blocks waiting to be claimed")
            sol = pending[0]

        op_ret = bytes.fromhex(sol["opReturnHex"])
        miner_plain = await asyncio.to_thread(self._address_plain_utxos, address)
        sel: list[dict] = []
        total_in = 0
        fee = self._estimate_fee(1, 3, len(op_ret))
        for u in miner_plain:
            sel.append(u)
            total_in += u["satoshis"]
            fee = self._estimate_fee(len(sel), 3, len(op_ret))
            if total_in >= DUST_KOINU + fee:
                break
        if total_in < DUST_KOINU + fee:
            raise RuntimeError(
                f"Your wallet needs at least {(DUST_KOINU + fee) / 1e8:.4f} spendable DOGE to broadcast this pending pool block."
            )

        pool_spk = self.wallet.script_pubkey()
        miner_spk = payout_script(st, h160)
        outputs: list[tuple[int, bytes]] = [(0, op_ret), (DUST_KOINU, pool_spk)]
        change = total_in - DUST_KOINU - fee
        if change >= DUST_KOINU:
            outputs.append((change, miner_spk))
            final_fee = fee
        else:
            final_fee = total_in - DUST_KOINU

        tx_inputs = [(u["txid"], u["vout"]) for u in sel]
        unsigned_tx = build_unsigned_tx(tx_inputs, outputs)
        prev_txs = [await asyncio.to_thread(self._get_prev_tx_bytes, u["txid"]) for u in sel]
        psbt_bytes = build_psbt(unsigned_tx, prev_txs, [1] * len(sel))

        prep_id = uuid.uuid4().hex
        self._claim_preps[prep_id] = {
            "solution_id": sol["id"],
            "token_id": sol["tokenId"],
            "ticker": sol["ticker"],
            "address": address,
            "miner_h160": h160,
            "miner_spk": miner_spk,
            "inputs": sel,
            "outputs": outputs,
            "unsigned_tx_hex": unsigned_tx.hex(),
            "created_m": time.monotonic(),
        }
        return {
            "ok": True,
            "prepId": prep_id,
            "solutionId": sol["id"],
            "tokenId": sol["tokenId"],
            "ticker": sol["ticker"],
            "psbtHex": psbt_bytes.hex(),
            "inputsToSign": [{"index": i, "sighashType": 1} for i in range(len(sel))],
            "feeKoinu": final_fee,
            "totalCostKoinu": DUST_KOINU + final_fee,
        }

    async def submit_pending_claim(self, prep_id: str, signed_psbt_hex: str) -> dict:
        if not prep_id or not signed_psbt_hex:
            raise ValueError("prepId and psbtHex are required")
        async with self._payout_lock:
            self.cleanup_expired_reservations()
            prep = self._claim_preps.get(prep_id)
            if not prep:
                raise ValueError("Pending claim preparation not found or expired")
            sol = self.store.get_solution(prep["solution_id"])
            if not sol or sol["status"] != "queued":
                self._claim_preps.pop(prep_id, None)
                raise RuntimeError("This pending pool block was already broadcast by another miner — your DOGE was not spent.")
            try:
                parsed_unsigned, input_maps = parse_psbt(_decode_psbt_str(signed_psbt_hex))
            except Exception as ex:
                raise ValueError(f"Invalid signed PSBT: {ex}") from ex
            if parsed_unsigned.hex() != prep["unsigned_tx_hex"]:
                raise ValueError("Signed PSBT does not match prepared claim transaction")

            sel = prep["inputs"]
            outputs = prep["outputs"]
            miner_spk = prep["miner_spk"]
            miner_h160 = prep["miner_h160"]
            all_inputs = [(u["txid"], int(u["vout"]), miner_spk) for u in sel]
            if len(input_maps) != len(all_inputs):
                raise ValueError("PSBT input count mismatch")

            script_sigs: list[bytes] = []
            for i in range(len(all_inputs)):
                sig, pub = extract_p2pkh_sig(input_maps[i], miner_h160)
                sh = legacy_sighash_all(all_inputs, outputs, i)
                if not verify_ecdsa_der(pub, sh, sig[:-1]):
                    raise ValueError(f"Invalid miner signature on claim input {i}")
                script_sigs.append(_push_data(sig) + _push_data(pub))

            raw_tx = assemble_signed_tx([(t, v) for t, v, _ in all_inputs], script_sigs, outputs)
            txid = await asyncio.to_thread(self.node_call, "sendrawtransaction", raw_tx.hex())
            self._mark_spent(sel)
            self.store.mark_solution(prep["solution_id"], "broadcast", claim_txid=txid)
            self._claim_preps.pop(prep_id, None)
            return {
                "ok": True,
                "solutionId": prep["solution_id"],
                "txid": txid,
                "tokenId": prep["token_id"],
                "ticker": prep["ticker"],
            }

    def public_stats(self) -> dict:
        self.cleanup_expired_reservations()
        tip = self.get_tip() if self.get_tip else None
        height = int(tip["height"]) if tip else 0
        st = self.store.stats()
        pc = self.list_pending_claims()
        return {
            "enabled": True,
            "zeroOperatorCost": True,
            "payoutModel": "confirmed-pplns",
            "feePercent": self.fee_bps / 100.0,
            "feeBps": self.fee_bps,
            "withdrawGasKoinu": self.withdraw_gas_koinu,
            "poolAddress": self.wallet.address,
            "network": self.network,
            "launch": self.launch_height,
            "launched": height >= self.launch_height,
            "tipHeight": height,
            "minPayoutWork": str(min_payout_for_token(0, 8)),
            "pendingClaimsCount": pc["count"],
            "pendingClaimsByToken": pc["byToken"],
            **st,
        }

    def miner_info(self, address: str) -> dict:
        self.cleanup_expired_reservations()
        decode_address(address, self.network)
        s = self.store.miner_summary(address, self._token_meta)
        pc = self.list_pending_claims()
        return {
            "address": address,
            "zeroOperatorCost": True,
            "feePercent": self.fee_bps / 100.0,
            "withdrawGasKoinu": self.withdraw_gas_koinu,
            "poolAddress": self.wallet.address,
            "minPayoutWork": str(min_payout_for_token(0, 8)),
            "pendingClaimsCount": pc["count"],
            "pendingClaimsByToken": pc["byToken"],
            **s,
        }


# ---------- Minimal local async HTTP/1.1 JSON server (zero external deps) ----------

async def _read_http_request(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str], bytes] | None:
    try:
        header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
    except Exception:
        return None
    head = header_bytes.decode("latin-1", errors="replace").split("\r\n")
    if not head or len(head[0].split(" ")) < 2:
        return None
    method, target = head[0].split(" ", 2)[:2]
    headers: dict[str, str] = {}
    for line in head[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0") or "0")
    if length > 262_144:
        return None
    body = await asyncio.wait_for(reader.readexactly(length), timeout=15) if length > 0 else b""
    return method.upper(), target, headers, body


def _http_response(status: int, reason: str, payload: Any) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdr = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(raw)}\r\n"
        f"Cache-Control: no-store\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    return hdr + raw


async def start_pps_http_server(
    engine: PpsEngine,
    bind: str,
    port: int,
    get_block_info: Callable[[int], dict | None] | None = None,
    on_solution_found: Callable[[], None] | None = None,
) -> asyncio.AbstractServer:
    share_limiter = SlidingWindowRateLimiter(PPS_SHARE_RPM, 60.0)
    prepare_limiter = SlidingWindowRateLimiter(PPS_PREPARE_RPM, 60.0)

    def _client_ip(headers: dict[str, str], writer: asyncio.StreamWriter) -> str:
        xff = headers.get("x-forwarded-for", "").split(",")[0].strip()
        if xff:
            return xff
        peer = writer.get_extra_info("peername")
        return str(peer[0]) if isinstance(peer, (tuple, list)) and peer else "unknown"

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            req = await _read_http_request(reader)
            if not req:
                writer.write(_http_response(400, "Bad Request", {"error": "Malformed HTTP request"}))
                await writer.drain()
                return
            method, target, headers, body = req
            client_ip = _client_ip(headers, writer)
            parsed = urllib.parse.urlsplit(target)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if method == "GET" and path == "/pps/stats":
                writer.write(_http_response(200, "OK", engine.public_stats()))
            elif method == "GET" and path == "/pps/job":
                tok_q = (qs.get("token") or ["0"])[0].strip()
                addr_q = (qs.get("address") or [""])[0].strip() or None
                dev_q = (qs.get("device") or ["cpu"])[0].strip().lower()
                diff_q = parse_share_diff((qs.get("diff") or [None])[0])
                tok_ref: int | str = int(tok_q) if tok_q.isdigit() else tok_q
                try:
                    job = engine.make_browser_job(tok_ref, miner_address=addr_q, device=dev_q, want_diff=diff_q)
                    writer.write(_http_response(200, "OK", job))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(503, "Service Unavailable", {"error": str(e)}))
            elif method == "POST" and path == "/pps/share":
                if not share_limiter.allow(client_ip):
                    writer.write(_http_response(429, "Too Many Requests", {"accepted": False, "error": "Rate limit exceeded on /pps/share — slow down"}))
                    await writer.drain()
                    return
                try:
                    data = json.loads(body.decode("utf-8"))
                    addr = str(data["address"]).strip()
                    token_id = int(data.get("tokenId", 0))
                    anchor_height = int(data["anchorHeight"])
                    anchor_hash = str(data["anchorHash"]).strip().lower()
                    version = int(data["version"], 16) if isinstance(data["version"], str) else int(data["version"])
                    ntime = int(data["time"])
                    en1 = bytes.fromhex(str(data["en1"]))
                    en2 = bytes.fromhex(str(data["en2"]))
                    nonce = int(data["nonce"])
                    bits = int(data["bits"], 16) if isinstance(data["bits"], str) else int(data["bits"])
                    dev_q = str(data.get("device") or "cpu").lower()
                    anchor_time = int(data.get("anchorTime", ntime))
                    meta = engine._token_meta(token_id)
                    if not meta:
                        raise ValueError(f"Unknown token_id {token_id}")
                    max_target = ref.PARAMS.get(engine.network, ref.PARAMS["mainnet"])["max_target"]
                    share_target = browser_share_target(int(meta["full_target"]), int(meta["reward"]), device=dev_q, max_target=max_target,
                                                        want_diff=parse_share_diff(data.get("shareDiff")))
                    res = await asyncio.to_thread(
                        engine.verify_and_record_share,
                        address=addr,
                        token_id=token_id,
                        anchor_height=anchor_height,
                        anchor_hash=anchor_hash,
                        anchor_time=anchor_time,
                        version=version,
                        ntime=ntime,
                        en1=en1,
                        en2=en2,
                        nonce=nonce,
                        bits=bits,
                        share_target=share_target,
                        source="browser",
                        verify_anchor_fn=get_block_info,
                    )
                    if res.get("hitBlock") and on_solution_found is not None:
                        on_solution_found()
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"accepted": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(400, "Bad Request", {"accepted": False, "error": str(e)}))
            elif method == "GET" and path.startswith("/pps/miner/"):
                addr = urllib.parse.unquote(path[len("/pps/miner/"):]).strip()
                try:
                    writer.write(_http_response(200, "OK", engine.miner_info(addr)))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"error": str(e)}))
            elif method == "POST" and path == "/pps/withdraw/prepare":
                if not prepare_limiter.allow(client_ip):
                    writer.write(_http_response(429, "Too Many Requests", {"ok": False, "error": "Rate limit exceeded on /pps/withdraw/prepare — wait a minute"}))
                    await writer.drain()
                    return
                try:
                    data = json.loads(body.decode("utf-8"))
                    addr = str(data["address"]).strip()
                    token_id = int(data.get("tokenId", 0))
                    req_amt = int(data["amount"]) if data.get("amount") not in (None, "") else None
                    res = await engine.prepare_withdraw(addr, token_id, requested_amount=req_amt)
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"ok": False, "error": str(e)}))
                except RuntimeError as e:
                    writer.write(_http_response(409, "Conflict", {"ok": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(500, "Internal Server Error", {"ok": False, "error": str(e)}))
            elif method == "POST" and path == "/pps/withdraw/finalize":
                try:
                    data = json.loads(body.decode("utf-8"))
                    res_id = str(data["reservationId"]).strip()
                    psbt_hex = str(data["psbtHex"]).strip()
                    res = await engine.finalize_withdraw(res_id, psbt_hex)
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"ok": False, "error": str(e)}))
                except RuntimeError as e:
                    writer.write(_http_response(409, "Conflict", {"ok": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(500, "Internal Server Error", {"ok": False, "error": str(e)}))
            elif method == "POST" and path == "/pps/withdraw/cancel":
                try:
                    data = json.loads(body.decode("utf-8"))
                    res_id = str(data["reservationId"]).strip()
                    addr = str(data["address"]).strip()
                    res = await engine.cancel_withdraw(res_id, addr)
                    writer.write(_http_response(200, "OK", res))
                except Exception as e:
                    writer.write(_http_response(400, "Bad Request", {"ok": False, "error": str(e)}))
            elif method == "GET" and path == "/pps/pending-claims":
                tid_s = qs.get("tokenId", [None])[0]
                tid = int(tid_s) if tid_s not in (None, "") else None
                writer.write(_http_response(200, "OK", engine.list_pending_claims(token_id=tid)))
            elif method == "POST" and path == "/pps/pending-claims/prepare":
                try:
                    data = json.loads(body.decode("utf-8"))
                    addr = str(data["address"]).strip()
                    sol_id = int(data["solutionId"]) if data.get("solutionId") not in (None, "") else None
                    tid = int(data["tokenId"]) if data.get("tokenId") not in (None, "") else None
                    res = await engine.prepare_pending_claim(addr, solution_id=sol_id, token_id=tid)
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"ok": False, "error": str(e)}))
                except RuntimeError as e:
                    writer.write(_http_response(409, "Conflict", {"ok": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(500, "Internal Server Error", {"ok": False, "error": str(e)}))
            elif method == "POST" and path == "/pps/pending-claims/submit":
                try:
                    data = json.loads(body.decode("utf-8"))
                    prep_id = str(data["prepId"]).strip()
                    psbt_hex = str(data["psbtHex"]).strip()
                    res = await engine.submit_pending_claim(prep_id, psbt_hex)
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"ok": False, "error": str(e)}))
                except RuntimeError as e:
                    writer.write(_http_response(409, "Conflict", {"ok": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(500, "Internal Server Error", {"ok": False, "error": str(e)}))
            elif method == "POST" and path == "/pps/withdraw":
                writer.write(_http_response(
                    400,
                    "Bad Request",
                    {"ok": False, "error": "Direct pool-funded withdraw is disabled; use /pps/withdraw/prepare and /pps/withdraw/finalize."},
                ))
            else:
                writer.write(_http_response(404, "Not Found", {"error": "Not found"}))
            await writer.drain()
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    return await asyncio.start_server(handle_client, bind, port)
