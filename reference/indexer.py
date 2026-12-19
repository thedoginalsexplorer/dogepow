"""DogePoW reference indexer (SPEC.md draft 0.1). Pure Python; reads blocks over RPC.

Everything another indexer must agree on lives here: the message parser, claim validation, the
difficulty schedule, rewards and allocation. The explorer's Rust module is checked against this.

  python indexer.py --network regtest --rpc-conf ../regtest/data/dogecoin.conf --launch 200 [--events out.jsonl]
"""
import argparse, base64, json, struct, urllib.request
import dogepow as d
import multi as mt
from multi import Multi

U64 = (1 << 64) - 1
UNDO_BLOCKS = 30   # block undo kept for reorgs

MAINNET_LAUNCH = 6505000  # SPEC §2 LAUNCH_HEIGHT, set 2026-12-17

PARAMS = {
    #            epoch  blocks_per_claim  max_per_block  start_target            max_target      reward (base units)  halving
    "mainnet": dict(epoch=720, blocks_per_claim=10, max_per_block=20, start_target=d.DIFF1_TARGET // 1_000_000, max_target=d.DIFF1_TARGET, reward=2_500 * 10**8, halving=200_000, anchor_window=10_080),
    "regtest": dict(epoch=20, blocks_per_claim=2, max_per_block=20, start_target=1 << 236, max_target=(1 << 252) - 1, reward=100 * 10**8, halving=50, anchor_window=30),
}
TIME_WINDOW = 7200


def rounded(t: int) -> int:
    return d.bits_to_target(d.target_to_bits(t))


# ---------- the message ----------

class Malformed(Exception):
    pass


def single_push(script: bytes):
    """The data of `OP_RETURN <one push>`, or None."""
    if len(script) < 2 or script[0] != 0x6A:
        return None
    op, rest = script[1], script[2:]
    if 1 <= op <= 0x4B:
        n, data = op, rest
    elif op == 0x4C and rest:
        n, data = rest[0], rest[1:]
    else:
        return None
    return data if len(data) == n else None


def read_varint(b: bytes, i: int):
    n = shift = 0
    for k in range(10):
        if i + k >= len(b):
            raise Malformed("truncated varint")
        byte = b[i + k]
        n |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if k > 0 and byte == 0:
                raise Malformed("non-minimal varint")
            if n > U64:
                raise Malformed("varint above 2^64-1")
            return n, i + k + 1
    raise Malformed("varint longer than 10 bytes")


def parse_message(data: bytes):
    """Sections of a WORK message body (after the 4-byte magic), or raise Malformed."""
    i, claim, edicts, pointer = 0, None, [], None
    while i < len(data):
        kind = data[i]; i += 1
        if kind == d.SEC_CLAIM:
            if claim is not None:
                raise Malformed("second CLAIM")
            if i + 25 > len(data):
                raise Malformed("truncated CLAIM")
            out = data[i]
            version, anchor, t = struct.unpack("<III", data[i + 1:i + 13])
            en1, en2 = data[i + 13:i + 17], data[i + 17:i + 21]
            nonce, = struct.unpack("<I", data[i + 21:i + 25])
            claim = dict(out=out, version=version, anchor=anchor, time=t, en1=en1, en2=en2, nonce=nonce)
            i += 25
        elif kind == d.SEC_EDICT:
            out, i = read_varint(data, i)
            amount, i = read_varint(data, i)
            edicts.append((out, amount))
        elif kind == d.SEC_POINTER:
            if pointer is not None:
                raise Malformed("second POINTER")
            pointer, i = read_varint(data, i)
        else:
            raise Malformed(f"unknown section {kind}")
    return claim, edicts, pointer


def find_message(outputs):
    """(index, body) of the first WORK message output, or (None, None)."""
    for n, script in enumerate(outputs):
        data = single_push(script)
        if data is not None and data[:4] == d.MAGIC + bytes([d.PROTOCOL_VERSION]):
            return n, data[4:]
    return None, None


def payout_of(script: bytes):
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return d.SCRIPT_P2PKH, script[3:23]
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22:] == b"\x87":
        return d.SCRIPT_P2SH, script[2:22]
    return None


def is_op_return(script: bytes) -> bool:
    return script[:1] == b"\x6a"


# ---------- state ----------

class Indexer(Multi):
    def __init__(self, network: str, launch: int, anchor_lookup):
        """anchor_lookup(height) -> (hash_display_hex, time) of the block at that height in this chain."""
        self.net, self.p, self.launch, self.anchor_lookup = network, PARAMS[network], launch, anchor_lookup
        self.height = launch - 1
        self.balances: dict[str, int] = {}          # "txid:vout" -> base units
        self.claims = 0                              # valid claims so far (sets the reward)
        self.minted = self.burned = 0
        self.seen: set[str] = set()                  # work hashes with a valid claim
        self.targets = [rounded(self.p["start_target"])]  # by epoch
        self.epoch_claims = 0
        self.events: list[dict] = []
        self.init_multi()

    # difficulty
    def epoch_of(self, h: int) -> int:
        return (h - self.launch) // self.p["epoch"]

    def target_for_anchor(self, h: int) -> int | None:
        """The target of the epoch block `h` is in: what a header anchored at `h` carries in its bits."""
        e = self.epoch_of(h)
        return self.targets[e] if 0 <= e < len(self.targets) else None

    def claim_target(self, anchor: int, height: int) -> int | None:
        """What a claim's work must meet: the harder (lower) of its anchor's target and the target of the
        epoch it is claimed in (SPEC §5), so mining on an old anchor of an easier epoch gains nothing."""
        a, c = self.target_for_anchor(anchor), self.target_for_anchor(height)
        return None if a is None or c is None else min(a, c)

    def reward(self, n: int) -> int:
        return self.p["reward"] >> (n // self.p["halving"]) if n // self.p["halving"] < 64 else 0

    def end_block(self, h: int):
        if (h - self.launch + 1) % self.p["epoch"] == 0:
            t = self.targets[-1]
            raw = t * (self.p["epoch"] // self.p["blocks_per_claim"]) // max(self.epoch_claims, 1)
            raw = max(t // 4, min(t * 4, raw))
            self.targets.append(rounded(min(raw, self.p["max_target"])))
            self.events.append({"height": h, "event": "epoch", "claims": self.epoch_claims, "next_bits": f"{d.target_to_bits(self.targets[-1]):08x}"})
            self.epoch_claims = 0

    # one transaction
    def check_claim(self, c, outputs, height) -> str | None:
        """None when valid, else the reason."""
        pay = payout_of(outputs[c["out"]])
        if pay is None:
            return "payout output is not P2PKH or P2SH"
        if not (self.launch <= c["anchor"] < height and height - c["anchor"] <= self.p["anchor_window"]):
            return "anchor outside the window"
        if not d.version_ok(c["version"]):
            return "version"
        anchor_hash, anchor_time = self.anchor_lookup(c["anchor"])
        if not anchor_time <= c["time"] <= anchor_time + TIME_WINDOW:
            return "time outside the window"
        target = self.target_for_anchor(c["anchor"])
        root = d.sha256d(d.preimage(self.net, pay[0], pay[1], c["en1"], c["en2"]))
        hdr = d.header(c["version"], bytes.fromhex(anchor_hash)[::-1], root, c["time"], d.target_to_bits(target), c["nonce"])
        if d.work_hash(hdr) > self.claim_target(c["anchor"], height):
            return "work above target"
        c["work_hash"] = d.sha256d(hdr)[::-1].hex()
        if c["work_hash"] in self.seen:
            return "solution already claimed"
        return None

    def apply_tx(self, txid: str, inputs: list[str], outputs: list[bytes], height: int, block_claims: list[int]):
        msg_at, body = find_message(outputs)
        if (body is not None and has_extended(body)) or any(
                op in b for b in self.tok_bal.values() for op in inputs) or any(
                op in b for b in self.lp_bal.values() for op in inputs):
            return self.apply_tx_multi(txid, inputs, outputs, height, block_claims, msg_at, body)
        held = sum(self.balances.pop(op, 0) for op in inputs)
        n_out = len(outputs)
        first_plain = next((i for i, s in enumerate(outputs) if not is_op_return(s)), None)
        alloc = [0] * n_out
        burn = 0
        ev = {"height": height, "txid": txid}
        msg_at, body = find_message(outputs)
        claim = edicts = pointer = None
        if body is not None:
            try:
                claim, edicts, pointer = parse_message(body)
                for o in [o for o, _ in edicts] + ([pointer] if pointer is not None else []) + ([claim["out"]] if claim else []):
                    if o >= n_out:
                        raise Malformed("output index does not exist")
            except Malformed as e:
                ev["malformed"] = str(e)
                claim, edicts, pointer = None, [], None
        if claim is not None:
            why = self.check_claim(claim, outputs, height)
            if why is None and block_claims[0] >= self.p["max_per_block"]:
                why = "block already has the maximum number of claims"
            if why is None:
                amount = self.reward(self.claims)
                self.claims += 1
                self.epoch_claims += 1
                block_claims[0] += 1
                self.seen.add(claim["work_hash"])
                self.minted += amount
                alloc[claim["out"]] += amount
                ev["claim"] = {"valid": True, "amount": amount, "out": claim["out"], "work_hash": claim["work_hash"]}
            else:
                ev["claim"] = {"valid": False, "reason": why}
        free = held
        for o, amount in edicts or []:
            moved = free if amount == 0 else min(amount, free)
            alloc[o] += moved
            free -= moved
        dest = pointer if pointer is not None else first_plain
        if dest is None:
            burn += free
        else:
            alloc[dest] += free
        for i, a in enumerate(alloc):
            if a and is_op_return(outputs[i]):
                burn += a
            elif a:
                self.balances[f"{txid}:{i}"] = self.balances.get(f"{txid}:{i}", 0) + a
        self.burned += burn
        if held or body is not None or any(alloc):
            ev["in"] = held
            ev["out"] = {str(i): a for i, a in enumerate(alloc) if a and not is_op_return(outputs[i])}
            if burn:
                ev["burned"] = burn
            self.events.append(ev)

    def apply_block(self, block: dict):
        h = block["height"]
        assert h == self.height + 1, "blocks must come in order"
        self._undo[h] = self.snapshot()
        for old in [k for k in self._undo if k <= h - UNDO_BLOCKS]:
            del self._undo[old]
        block_claims = [0]
        for tx in block["tx"]:
            if "coinbase" in tx["vin"][0]:
                continue  # coinbase transactions carry no WORK messages (SPEC §6)
            inputs = [f'{v["txid"]}:{v["vout"]}' for v in tx["vin"]]
            outputs = [bytes.fromhex(o["scriptPubKey"]["hex"]) for o in tx["vout"]]
            self.apply_tx(tx["txid"], inputs, outputs, h, block_claims)
        self.end_block(h)
        self.end_block_tokens(h)
        self.height = h

    def summary(self) -> dict:
        return {"height": self.height, "claims": self.claims, "minted": self.minted, "burned": self.burned,
                "supply": sum(self.balances.values()), "coins": len(self.balances),
                "epoch": self.epoch_of(self.height + 1),
                "next_bits": f"{d.target_to_bits(self.targets[-1]):08x}"}


# ---------- RPC sync ----------

def rpc_from_conf(conf: str, port: int):
    c = dict(l.strip().split("=", 1) for l in open(conf) if "=" in l and not l.startswith("#"))
    auth = "Basic " + base64.b64encode(f"{c['rpcuser']}:{c['rpcpassword']}".encode()).decode()
    def call(m, *p):
        r = urllib.request.Request(f"http://127.0.0.1:{c.get('rpcport', port)}", data=json.dumps({"id": 1, "method": m, "params": list(p)}).encode())
        r.add_header("Authorization", auth)
        out = json.load(urllib.request.urlopen(r, timeout=60))
        if out.get("error"):
            raise RuntimeError(out["error"])
        return out["result"]
    return call


def sync(ix: Indexer, rpc, to: int | None = None):
    tip = rpc("getblockcount") if to is None else to
    for h in range(ix.height + 1, tip + 1):
        ix.apply_block(rpc("getblock", rpc("getblockhash", h), 2))


def anchor_lookup_from(rpc):
    cache = {}
    def look(h):
        if h not in cache:
            b = rpc("getblock", rpc("getblockhash", h))
            cache[h] = (b["hash"], b["time"])
        return cache[h]
    return look


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", default="regtest", choices=list(PARAMS))
    ap.add_argument("--rpc-conf", required=True)
    ap.add_argument("--port", type=int, default=18332)
    ap.add_argument("--launch", type=int, required=True)
    ap.add_argument("--events")
    ap.add_argument("--balances")
    a = ap.parse_args()
    rpc = rpc_from_conf(a.rpc_conf, a.port)
    ix = Indexer(a.network, a.launch, anchor_lookup_from(rpc))
    sync(ix, rpc)
    if a.events:
        with open(a.events, "w") as f:
            for e in ix.events:
                f.write(json.dumps(e) + "\n")
    if a.balances:
        json.dump(ix.balances, open(a.balances, "w"), indent=1, sort_keys=True)
    print(json.dumps(ix.summary()))


# ---------- multi-token messages (SPEC sections 9-15) ----------


EXTENDED = {d.SEC_DEPLOY, d.SEC_TOKEN_CLAIM, d.SEC_TOKEN_EDICT, d.SEC_SWAP, d.SEC_POOL_ADD, d.SEC_POOL_REMOVE}
def has_extended(body: bytes) -> bool:
    """Whether the message has a section 0x04-0x09 at a section boundary. Legacy messages are parsed
    exactly as before; this scan only decides which parser runs, and both reject malformed legacy
    messages the same way."""
    i = 0
    try:
        while i < len(body):
            kind = body[i]; i += 1
            if kind in EXTENDED:
                return True
            if kind == d.SEC_CLAIM:
                i += 25
            elif kind == d.SEC_EDICT:
                _, i = read_varint(body, i)
                _, i = read_varint(body, i)
            elif kind == d.SEC_POINTER:
                _, i = read_varint(body, i)
            else:
                return False
    except Malformed:
        return False
    return False


def parse_multi(data: bytes):
    """Sections of a message that uses 0x04-0x09, in order, or raise Malformed. Output indexes are
    checked by the caller."""
    i, ops = 0, []
    n_claim = n_pointer = 0
    def fixed(n):
        nonlocal i
        if i + n > len(data):
            raise Malformed("truncated section")
        b = data[i:i + n]; i += n
        return b
    while i < len(data):
        kind = data[i]; i += 1
        if kind == d.SEC_CLAIM:
            n_claim += 1
            if n_claim > 1:
                raise Malformed("second CLAIM")
            b = fixed(25)
            out = b[0]
            version, anchor, t = struct.unpack("<III", b[1:13])
            nonce, = struct.unpack("<I", b[21:25])
            ops.append(("claim", dict(out=out, version=version, anchor=anchor, time=t, en1=b[13:17], en2=b[17:21], nonce=nonce)))
        elif kind == d.SEC_EDICT:
            out, i = read_varint(data, i)
            amount, i = read_varint(data, i)
            ops.append(("edict", 0, out, amount))
        elif kind == d.SEC_POINTER:
            n_pointer += 1
            if n_pointer > 1:
                raise Malformed("second POINTER")
            p, i = read_varint(data, i)
            ops.append(("pointer", p))
        elif kind == d.SEC_DEPLOY:
            n = fixed(1)[0]
            if not 1 <= n <= 12:
                raise Malformed("ticker length must be 1 to 12")
            tick = fixed(n)
            div = fixed(1)[0]
            vals = []
            for _ in range(5):
                v, i = read_varint(data, i)
                vals.append(v)
            ops.append(("deploy", dict(ticker=tick, divisibility=div, per_claim=vals[0], max_claims=vals[1],
                                       start_difficulty=vals[2], halving_claims=vals[3], claim_work=vals[4])))
        elif kind == d.SEC_TOKEN_CLAIM:
            tid, i = read_varint(data, i)
            b = fixed(25)
            version, anchor, t = struct.unpack("<III", b[1:13])
            nonce, = struct.unpack("<I", b[21:25])
            ops.append(("tclaim", tid, dict(out=b[0], version=version, anchor=anchor, time=t, en1=b[13:17], en2=b[17:21], nonce=nonce)))
        elif kind == d.SEC_TOKEN_EDICT:
            tid, i = read_varint(data, i)
            out, i = read_varint(data, i)
            amount, i = read_varint(data, i)
            ops.append(("edict", tid, out, amount))
        elif kind == d.SEC_SWAP:
            tid, i = read_varint(data, i)
            direction = fixed(1)[0]
            if direction > 1:
                raise Malformed("SWAP direction must be 0 or 1")
            a, i = read_varint(data, i)
            m, i = read_varint(data, i)
            o, i = read_varint(data, i)
            if a == 0:
                raise Malformed("SWAP amount_in is 0")
            ops.append(("swap", tid, direction, a, m, o))
        elif kind == d.SEC_POOL_ADD:
            tid, i = read_varint(data, i)
            w, i = read_varint(data, i)
            t, i = read_varint(data, i)
            m, i = read_varint(data, i)
            o, i = read_varint(data, i)
            if w == 0 or t == 0:
                raise Malformed("POOL_ADD amounts must be above 0")
            ops.append(("add", tid, w, t, m, o))
        elif kind == d.SEC_POOL_REMOVE:
            tid, i = read_varint(data, i)
            lp, i = read_varint(data, i)
            mw, i = read_varint(data, i)
            mtk, i = read_varint(data, i)
            o, i = read_varint(data, i)
            if lp == 0:
                raise Malformed("POOL_REMOVE lp_amount is 0")
            ops.append(("remove", tid, lp, mw, mtk, o))
        else:
            raise Malformed(f"unknown section {kind}")
    return ops