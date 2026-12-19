"""DogePoW stratum v1 bridge (draft 0.1 of ../SPEC.md).

Point a Bitaxe or any SHA-256 stratum miner at it with a Dogecoin address as the username. Every new
Dogecoin block becomes a job anchored to it (SPEC §8); the miner's address is hashed into coinb1, so
whatever it finds can only pay that address. Shares are checked here; a share that also meets the
protocol target is a solution, written with its ready-made claim output to solutions.jsonl.

On mainnet the bridge follows the launch (block 6,505,000) and hands out no work before it: nothing
found earlier can be claimed. It records every solution, and the miner claims it from their own
wallet within ANCHOR_WINDOW blocks (about 7 days; DPAYMARKET reads the file and builds the claim).
With --broadcast it instead sends each claim from the node's own wallet (createrawtransaction / fundrawtransaction / signrawtransaction), checking
the funded transaction still has the claim at output 0 and the payout at output 1. On mainnet that
spends real DOGE (0.01 to the payout plus the network fee), so it also needs --spend-real-doge, and a
claim whose fee is above --max-fee is not sent.

  python bridge.py --conf C:/path/dogecoin.conf [--bind 127.0.0.1] [--port 3334] [--difficulty 1000000]
"""
import argparse, asyncio, base64, copy, hashlib, json, math, os, re, struct, sys, time, urllib.error, urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference"))
import dogepow as d  # noqa: E402
import indexer as ref  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pps as pps_mod  # noqa: E402

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# Address version bytes: (P2PKH, P2SH) per network.
VERSIONS = {"mainnet": (0x1E, 0x16), "testnet": (0x71, 0xC4), "regtest": (0x6F, 0xC4)}
KEEP_JOBS = 6  # stratum jobs a miner may still submit to (a stale job's work is still claimable later)
ERR_JOB, ERR_DUP, ERR_LOW, ERR_AUTH = 21, 22, 23, 24


def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def decode_address(addr: str, network: str):
    """(script_type, hash160) of a Dogecoin address, or raise ValueError."""
    n = 0
    for c in addr:
        if c not in B58:
            raise ValueError("not base58")
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25 or hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] != raw[21:]:
        raise ValueError("bad checksum")
    p2pkh, p2sh = VERSIONS[network]
    if raw[0] == p2pkh:
        return d.SCRIPT_P2PKH, raw[1:21]
    if raw[0] == p2sh:
        return d.SCRIPT_P2SH, raw[1:21]
    raise ValueError(f"not a {network} address")


def encode_address(script_type: int, h160: bytes, network: str) -> str:
    raw = bytes([VERSIONS[network][0 if script_type == d.SCRIPT_P2PKH else 1]]) + h160
    raw += hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def payout_script(script_type: int, h160: bytes) -> bytes:
    if script_type == d.SCRIPT_P2PKH:
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    return b"\xa9\x14" + h160 + b"\x87"


class Node:
    def __init__(self, conf: str, url: str | None):
        c = {}
        for line in open(conf, encoding="utf-8"):
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                c.setdefault(k.strip(), v.strip())
        self.url = url or f"http://127.0.0.1:{c.get('rpcport', '22555')}"
        self.auth = "Basic " + base64.b64encode(f"{c['rpcuser']}:{c['rpcpassword']}".encode()).decode()

    def call(self, method, *params):
        req = urllib.request.Request(self.url, data=json.dumps({"id": 1, "method": method, "params": list(params)}).encode())
        req.add_header("Authorization", self.auth)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                out = json.load(r)
        except urllib.error.HTTPError as e:  # the node puts its error message in the body
            out = json.load(e)
        if out.get("error"):
            raise RuntimeError(out["error"])
        return out["result"]


class Job:
    def __init__(self, jid: str, height: int, block_hash: str, block_time: int, bits: int):
        self.id, self.height, self.time, self.bits = jid, height, block_time, bits
        self.prev_internal = bytes.fromhex(block_hash)[::-1]
        self.target = d.bits_to_target(bits)
        self.created = time.time()
        self.seen: set[bytes] = set()  # work hashes already accepted on this job

    def stratum_prevhash(self) -> str:
        # Stratum sends the internal-order hash with each 4-byte word byte-swapped.
        p = self.prev_internal
        return b"".join(p[i:i + 4][::-1] for i in range(0, 32, 4)).hex()


CHECKPOINT_DEPTH = 12   # blocks behind the tip: deeper reorgs read again from the launch block
CHECKPOINT_EVERY = 20
MAX_QUEUE = 500          # --broadcast: solutions waiting to be claimed


class Bridge:
    def __init__(self, args):
        self.args = args
        self.node = Node(args.conf, args.rpc_url)
        self.bits = int(args.target_bits, 16) if args.target_bits else d.target_to_bits(int(d.DIFF1_TARGET / args.difficulty))
        self.jobs: dict[str, Job] = {}
        self.current: Job | None = None
        self.clients: set["Client"] = set()
        self.next_en1 = int.from_bytes(os.urandom(2), "big") << 16
        self.next_job = 0
        self.stats = {"shares": 0, "solutions": 0, "rejected": 0}
        self.pool = PoolStats()
        try:
            st = json.load(open(args.stats + ".state", encoding="utf-8"))
            if time.time() - st.get("saved", 0) < DAY:
                self.pool.load(st)
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            pass
        # With --launch the bridge follows the protocol's own difficulty through the reference indexer.
        self.ix = self.new_index() if args.launch else None
        self.ix_hash = None          # hash of the block self.ix last indexed (to notice reorgs)
        self.checkpoint = None       # (copy of the index, its block hash) some blocks back, to rewind to on a reorg
        self.tip_height = None
        self.tip_info: dict | None = None
        self._tok_cache: dict[str, tuple[float, dict | None]] = {}
        self._tok_cache_max = 512
        self._block_cache: dict[int, tuple[float, dict]] = {}
        self._block_cache_max = 256
        self._ip_counts: dict[str, int] = {}
        self.pps_wake = asyncio.Event()
        self.pps = pps_mod.PpsEngine(
            network=args.network,
            wallet_path=args.pps_wallet,
            db_path=args.pps_db,
            node_call=self.node.call,
            get_tip=self.get_tip_info,
            get_token_info=self.get_token_info,
            tde_client=pps_mod.TdeClient(args.tde_url, args.tde_api_key),
            launch_height=args.launch if args.launch is not None else (ref.MAINNET_LAUNCH if args.network == "mainnet" else 0),
            fee_bps=args.pps_fee_bps,
        )
        log(f"PPS enabled ({args.pps_fee_bps / 100:.2f}% fee); pool payout address: {self.pps.wallet.address}")
        # Claims wait here and go out in the background: never more than --max-claims-per-block of
        # ours waiting in the mempool at once (only MAX_PER_BLOCK claims count per block, so the next
        # block can't be handed more), never after their anchor has gone stale, and never past the
        # --max-doge-per-day budget.
        self.queue: list[dict] = []
        self.in_flight: list[str] = []               # our claim txids not yet in a block
        self.spent: list[tuple[float, float]] = []   # (time, DOGE) of each claim sent
        self.wake = asyncio.Event()

    def new_index(self):
        return ref.Indexer(self.args.network, self.args.launch, ref.anchor_lookup_from(self.node.call))

    def new_en1(self) -> bytes:
        self.next_en1 = (self.next_en1 + 1) & 0xFFFFFFFF
        return self.next_en1.to_bytes(4, "big")

    async def watch_tip(self):
        last = None
        while True:
            try:
                tip = await asyncio.to_thread(self.node.call, "getbestblockhash")
                if tip != last:
                    b = await asyncio.to_thread(self.node.call, "getblock", tip)
                    last = tip
                    bits = self.bits
                    self.tip_height = b["height"]
                    self.tip_info = {"height": b["height"], "hash": tip, "time": b["time"]}
                    self._cache_block(b["height"], self.tip_info)
                    if self.ix and b["height"] < self.args.launch:
                        log(f"waiting for the launch: block {self.args.launch:,}, {self.args.launch - b['height']:,} to go; no work handed out before it")
                        await asyncio.sleep(self.args.poll)
                        continue
                    self.wake.set()
                    if self.ix:
                        await asyncio.to_thread(self.follow, b["height"])
                        t = self.ix.target_for_anchor(b["height"])
                        if t is not None:
                            bits = d.target_to_bits(t)
                    self.next_job += 1
                    job = Job(f"{self.next_job:x}", b["height"], tip, b["time"], bits)
                    self.jobs[job.id] = job
                    self.current = job
                    for old in sorted(self.jobs.values(), key=lambda j: j.height)[:-KEEP_JOBS]:
                        del self.jobs[old.id]
                    log(f"job {job.id}: anchor {job.height} {tip[:16]}... target bits {job.bits:08x}, {len(self.clients)} miner(s)")
                    for c in list(self.clients):
                        c.notify(job, clean=True)
            except Exception as e:  # keep serving the last job; the node may be busy
                log("tip check failed:", type(e).__name__, str(e)[:120])
            await asyncio.sleep(self.args.poll)

    def get_tip_info(self) -> dict | None:
        if self.tip_info is not None:
            return self.tip_info
        try:
            tip = self.node.call("getbestblockhash")
            b = self.node.call("getblock", tip)
            self.tip_height = b["height"]
            self.tip_info = {"height": b["height"], "hash": tip, "time": b["time"]}
            self._cache_block(b["height"], self.tip_info)
            return self.tip_info
        except Exception:
            return None

    def _cache_block(self, height: int, info: dict) -> None:
        self._block_cache[height] = (time.time(), info)
        if len(self._block_cache) > self._block_cache_max:
            oldest = next(iter(self._block_cache))
            self._block_cache.pop(oldest, None)

    def get_block_info(self, height: int) -> dict | None:
        if self.tip_info and int(self.tip_info.get("height", -1)) == height:
            return self.tip_info
        for j in self.jobs.values():
            if j.height == height:
                return {"height": j.height, "hash": j.prev_internal[::-1].hex(), "time": j.time}
        cached = self._block_cache.get(height)
        if cached and time.time() - cached[0] < 300.0:
            return cached[1]
        try:
            h = self.node.call("getblockhash", height)
            blk = self.node.call("getblockheader", h)
            info = {"height": height, "hash": h, "time": blk["time"]}
            self._cache_block(height, info)
            return info
        except Exception:
            return None

    def get_token_info(self, token_ref: int | str) -> dict | None:
        key = str(token_ref).strip().upper()
        if key in ("0", "WORK"):
            p = ref.PARAMS.get(self.args.network, ref.PARAMS["mainnet"])
            if self.ix is not None and self.tip_height is not None and self.tip_height >= self.args.launch:
                t = self.ix.target_for_anchor(self.tip_height) or self.ix.targets[-1]
                reward = self.ix.reward(self.ix.claims)
                bits = d.target_to_bits(t)
                full_target = d.bits_to_target(bits)
            else:
                bits = self.current.bits if self.current else self.bits
                full_target = d.bits_to_target(bits)
                reward = p["reward"]
            return {
                "token_id": 0, "ticker": "WORK", "divisibility": 8,
                "reward": reward, "per_claim": reward,
                "full_target": full_target, "bits": bits,
                "claim_work": 0, "minted_out": False,
            }
        # Check reference indexer first if active
        if self.ix is not None:
            tid = int(key) if key.isdigit() else self.ix.by_ticker.get(key)
            if tid and tid in self.ix.tokens:
                tok = self.ix.tokens[tid]
                t = tok["targets"][-1]
                bits = d.target_to_bits(t)
                return {
                    "token_id": tid, "ticker": tok["ticker"], "divisibility": tok["divisibility"],
                    "reward": self.ix.tok_reward(tok), "per_claim": tok["per_claim"],
                    "full_target": d.bits_to_target(bits), "bits": bits,
                    "claim_work": tok["claim_work"], "minted_out": tok["claims"] >= tok["max_claims"],
                }
        # Fallback to TDE API with 10s cache
        now = time.time()
        cached = self._tok_cache.get(key)
        if cached:
            ttl = 10.0 if cached[1] is not None else 5.0
            if now - cached[0] < ttl:
                return cached[1]
        if len(self._tok_cache) >= self._tok_cache_max:
            # Evict expired or oldest entries to bound memory against ticker spam (B10)
            expired = [k for k, (ts, v) in self._tok_cache.items() if now - ts >= (10.0 if v is not None else 5.0)]
            for k in expired:
                self._tok_cache.pop(k, None)
            while len(self._tok_cache) >= self._tok_cache_max:
                self._tok_cache.pop(next(iter(self._tok_cache)), None)
        try:
            tde = self.pps.tde
            tok = tde.get(f"/dogepow/token/{key}")
            if not tok or "id" not in tok:
                self._tok_cache[key] = (now, None)
                return None
            tid = int(tok["id"])
            div = int(tok.get("divisibility", 8))
            per_claim = int(tok.get("perClaim", tok.get("per_claim", 0)))
            max_claims = int(tok.get("maxClaims", tok.get("max_claims", 0)))
            claims = int(tok.get("claims", 0))
            halving = int(tok.get("halvingClaims", tok.get("halving_claims", 0)))
            reward = (per_claim >> (claims // halving)) if (halving > 0 and (claims // halving) < 64) else (0 if halving > 0 else per_claim)
            tip = self.get_tip_info()
            bits = self.bits
            full_target = d.bits_to_target(bits)
            if tip:
                try:
                    tgt = tde.get(f"/dogepow/token/{tid}/target/{tip['height']}")
                    if tgt and tgt.get("compactBits"):
                        bits = int(tgt["compactBits"], 16)
                        full_target = int(tgt["targetHex"], 16) if tgt.get("targetHex") else d.bits_to_target(bits)
                except Exception:
                    if tok.get("targetHex"):
                        full_target = int(tok["targetHex"], 16)
                        bits = d.target_to_bits(full_target)
            res = {
                "token_id": tid, "ticker": str(tok["ticker"]), "divisibility": div,
                "reward": reward, "per_claim": per_claim,
                "full_target": full_target, "bits": bits,
                "claim_work": int(tok.get("claimWork", tok.get("claim_work", 0))),
                "minted_out": max_claims > 0 and claims >= max_claims,
            }
            self._tok_cache[key] = (now, res)
            return res
        except Exception:
            return None

    async def pps_auto_claimer(self):
        # Periodically claim queued PPS full-difficulty solutions using the pool hot wallet.
        while True:
            try:
                await asyncio.wait_for(self.pps_wake.wait(), timeout=30.0)
            except asyncio.TimeoutError:
                pass
            self.pps_wake.clear()
            try:
                async with self.pps._payout_lock:
                    n = await asyncio.to_thread(self.pps.auto_claim_queued_solutions)
                    confirmed, requeued = await asyncio.to_thread(self.pps.reconcile_broadcast_claims)
                if n:
                    log(f"PPS auto-claimer broadcast {n} pool claim(s)")
                if confirmed:
                    log(f"PPS reconciled {confirmed} confirmed pool claim(s) and credited miner balances")
                if requeued:
                    log(f"PPS re-queued {requeued} dropped pool claim(s) for retry")
            except Exception as e:
                log("PPS auto-claimer check failed:", type(e).__name__, str(e)[:120])

    def follow(self, height: int):
        """Bring the reference index to `height`. After a reorg, go back to the checkpoint (an index
        copy CHECKPOINT_DEPTH+ blocks behind the tip) if its block is still in the chain, else read
        again from the launch block."""
        call = self.node.call
        if self.ix.height >= self.args.launch and (self.ix.height > height or call("getblockhash", self.ix.height) != self.ix_hash):
            cp = self.checkpoint
            if cp and cp[0].height <= height and call("getblockhash", cp[0].height) == cp[1]:
                log(f"reorg below block {self.ix.height}: going back to block {cp[0].height}")
                self.ix = copy.deepcopy(cp[0])
            else:
                log(f"reorg below block {self.ix.height}: re-reading DogePoW from the launch block")
                self.ix = self.new_index()
                self.checkpoint = None
            # anchor hashes and times the old lookup remembered may belong to the replaced blocks
            self.ix.anchor_lookup = ref.anchor_lookup_from(call)
        keep = height - CHECKPOINT_DEPTH
        if keep >= self.args.launch and keep > self.ix.height and (not self.checkpoint or keep - self.checkpoint[0].height >= CHECKPOINT_EVERY):
            ref.sync(self.ix, call, keep)
            self.ix.events.clear()
            snap = copy.copy(self.ix)
            snap.anchor_lookup = None
            self.checkpoint = (copy.deepcopy(snap), call("getblockhash", keep))
        ref.sync(self.ix, call, height)
        self.ix.events.clear()           # the bridge only needs the counters and targets
        self.ix_hash = call("getblockhash", self.ix.height) if self.ix.height >= self.args.launch else None

    def spent_today(self) -> float:
        now = time.time()
        self.spent = [(t, v) for t, v in self.spent if now - t < 86400]
        return sum(v for _, v in self.spent)

    def enqueue(self, entry: dict):
        # only MAX_PER_BLOCK claims per block can count, for ANCHOR_WINDOW blocks: more than that waiting is never sent
        if len(self.queue) >= MAX_QUEUE:
            entry["claim_error"] = f"queue full ({MAX_QUEUE} solutions already waiting); not sent"
            self.record(entry)
            log(f"solution {entry['work_hash'][:16]}... from {entry['address']}: {entry['claim_error']}")
            return
        self.queue.append(entry)
        self.wake.set()

    async def claimer(self):
        """Sends queued claims; see the comment in __init__."""
        while True:
            await self.wake.wait()
            self.wake.clear()
            tip = self.tip_height
            if tip is None:
                continue
            self.in_flight = await asyncio.to_thread(self.still_unconfirmed, self.in_flight)
            self.queue.sort(key=lambda e: e["anchor_height"])       # the oldest expire first
            while self.queue:
                e = self.queue[0]
                if tip + 1 - e["anchor_height"] > ref.PARAMS[self.args.network]["anchor_window"]:
                    self.queue.pop(0)
                    e["claim_error"] = f"expired: no free claim slot before block {e['claim_by_height']}"
                    self.record(e); log(f"solution {e['work_hash'][:16]}... from {e['address']} {e['claim_error']}")
                    continue
                if len(self.in_flight) >= self.args.max_claims_per_block:
                    break                                           # wait for the next block
                if self.args.max_doge_per_day and self.spent_today() + 0.01 + self.args.max_fee > self.args.max_doge_per_day:
                    self.queue.pop(0)
                    e["claim_error"] = f"daily budget of {self.args.max_doge_per_day:g} DOGE reached; not sent"
                    self.record(e); log(f"solution {e['work_hash'][:16]}... from {e['address']}: {e['claim_error']}")
                    continue
                self.queue.pop(0)
                try:
                    e["claim_txid"], fee = await asyncio.to_thread(self.broadcast, e)
                    self.in_flight.append(e["claim_txid"])
                    self.spent.append((time.time(), 0.01 + fee))
                    note = f"claimed in {e['claim_txid']}"
                except Exception as ex:
                    e["claim_error"] = str(ex)[:200]
                    note = f"claim failed: {e['claim_error']}"
                self.record(e)
                log(f"SOLUTION for {e['address']} on anchor {e['anchor_height']}: {e['work_hash'][:24]}... ({note})")

    async def stats_writer(self):
        """Every 15 s: the pool page's statistics (--stats), and the day's history for a restart."""
        while True:
            await asyncio.sleep(15)
            try:
                write_json(self.args.stats, {"network": self.args.network, **self.pool.snapshot()})
                write_json(self.args.stats + ".state", {"saved": int(time.time()), **self.pool.state()})
            except Exception as e:  # e.g. the file is being read right now: next time
                log("stats not written:", type(e).__name__, str(e)[:120])

    def lock_small_coins(self):
        """Keep the wallet from paying claims with small coins: an inscription, Dune, Bone or WORK sits
        on a coin of a few DOGE at most (0.001 / 0.01 / 0.1 is usual), and spending it as a fee would
        lose what it carries. Only coins of --min-funding-coin DOGE or more fund claims."""
        small = [{"txid": u["txid"], "vout": u["vout"]} for u in self.node.call("listunspent", 0)
                 if float(u["amount"]) < self.args.min_funding_coin]
        if small:
            self.node.call("lockunspent", False, small)

    def still_unconfirmed(self, txids: list[str]) -> list[str]:
        """The txids still waiting in the mempool (a txid the node no longer has there was mined or dropped)."""
        left = []
        for t in txids:
            try:
                self.node.call("getmempoolentry", t)
                left.append(t)
            except Exception:
                pass
        return left

    def broadcast(self, entry: dict) -> tuple[str, float]:
        """Send a claim from the node wallet. Returns (txid, network fee in DOGE)."""
        if self.args.network == "mainnet" and not self.args.spend_real_doge:
            raise RuntimeError("broadcasting on mainnet needs --spend-real-doge")
        self.lock_small_coins()
        op = bytes.fromhex(entry["claim_outputs"][0]["script"])
        payload = op[2:] if op[1] < 0x4C else op[3:]
        outputs = {"data": payload.hex(), entry["address"]: 0.01}
        raw = self.node.call("createrawtransaction", [], outputs)
        funded = self.node.call("fundrawtransaction", raw, {"changePosition": 2})
        if float(funded.get("fee", 0)) > self.args.max_fee:
            raise RuntimeError(f"fee {funded.get('fee')} DOGE is above --max-fee {self.args.max_fee}; not sent")
        tx = self.node.call("decoderawtransaction", funded["hex"])
        vout = tx["vout"]
        if (vout[0]["scriptPubKey"]["hex"] != op.hex()
                or vout[1]["scriptPubKey"]["hex"] != entry["claim_outputs"][1]["script"]):
            raise RuntimeError("funded transaction moved the claim or payout output")
        signed = self.node.call("signrawtransaction", funded["hex"])
        if not signed.get("complete"):
            raise RuntimeError("could not sign the claim")
        txid = self.node.call("sendrawtransaction", signed["hex"])
        # The payout output now carries WORK. When the payout address is in this same wallet, keep the
        # wallet from spending it as plain DOGE to fund the next claim (that would move the WORK).
        self.node.call("lockunspent", False, [{"txid": txid, "vout": 1}])
        return txid, float(funded.get("fee", 0))

    def record(self, entry: dict):
        with open(self.args.solutions, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


# ---------- pool statistics (what a mining pool page shows) ----------

TWO32 = 2 ** 32
STATS_MAX_MINERS = 5000    # addresses tracked at once (the oldest idle ones go first)
STATS_MAX_WORKERS = 50     # worker names per address; more share the name "other"
DAY = 86400


class Meter:
    """Accepted share difficulty per minute (last hour) and per 10 minutes (last day), with counts.
    Each share of difficulty D stands for D * 2^32 hashes on average."""

    def __init__(self):
        self.minutes: dict[int, float] = {}
        self.tens: dict[int, list] = {}   # 10-minute slot -> [difficulty, accepted, rejected, solutions]
        # first accepted share: a miner that just started isn't averaged over time it wasn't there. The
        # minutes aren't kept over a restart, so the 10-minute and hour rates count from this run's first.
        self.first: float | None = None
        self.first_here: float | None = None

    def add(self, now: float, diff: float = 0.0, rejected: int = 0, solution: int = 0):
        if diff:
            if self.first is None:
                self.first = now
            if self.first_here is None:
                self.first_here = now
            m = int(now // 60)
            self.minutes[m] = self.minutes.get(m, 0.0) + diff
        b = self.tens.setdefault(int(now // 600), [0.0, 0, 0, 0])
        b[0] += diff
        b[1] += 1 if diff else 0
        b[2] += rejected
        b[3] += solution

    def prune(self, now: float):
        m0, t0 = int(now // 60) - 60, int(now // 600) - 144
        for k in [k for k in self.minutes if k <= m0]:
            del self.minutes[k]
        for k in [k for k in self.tens if k <= t0]:
            del self.tens[k]

    def rate(self, now: float, seconds: int) -> float:
        """Average hashes per second over the last `seconds` (10 min or 1 h from minutes, longer from 10-minute slots)."""
        if seconds <= 3600:
            m0 = int(now // 60) - seconds // 60
            total, start = sum(v for k, v in self.minutes.items() if k > m0), (m0 + 1) * 60
        else:
            t0 = int(now // 600) - seconds // 600
            total, start = sum(v[0] for k, v in self.tens.items() if k > t0), (t0 + 1) * 600
        first = self.first_here if seconds <= 3600 else self.first
        if first is not None:
            start = max(start, first)
        return total * TWO32 / max(now - start, 60)

    def counts(self) -> tuple[int, int, int]:
        """(accepted, rejected, solutions) over the last day."""
        return tuple(sum(v[i] for v in self.tens.values()) for i in (1, 2, 3))

    def history(self, now: float) -> list:
        """[slot start, hashes per second] for each finished 10-minute slot of the last day."""
        cur = int(now // 600)
        return [[t * 600, round(self.tens[t][0] * TWO32 / 600) if t in self.tens else 0] for t in range(cur - 144, cur)]

    def busy(self) -> bool:
        return bool(self.tens)


class Worker:
    def __init__(self, now: float):
        self.meter = Meter()
        self.online = 0          # connections using this name now
        self.since = now         # when the current connection came
        self.last_share = 0.0
        self.best = 0.0          # highest share difficulty
        self.difficulty = 0.0    # share difficulty of the latest connection


class Miner:
    def __init__(self):
        self.meter = Meter()
        self.workers: dict[str, Worker] = {}
        self.best = 0.0
        self.last_share = 0.0
        self.solutions_total = 0


def worker_name(user: str) -> str:
    """The part after the first dot of a stratum username, letters, digits, _ and - only (32 at most)."""
    name = user.split(".", 1)[1] if "." in user else ""
    return re.sub(r"[^A-Za-z0-9_-]", "", name)[:32] or "default"

def parse_stratum_password(pw: str, default_pps: bool = False) -> tuple[bool, str | None]:
    """Parse explicit Stratum password flags: e.g. 'x', 'pps', 't=CAT', 'x,t=CAT', 'pps,t=CAT'.

    Returns (pps_mode, token_ref_or_None). Never interprets worker names as token tickers (B4).
    """
    pps_mode = bool(default_pps)
    token_ref: str | None = None
    for raw_tok in re.split(r"[,;]+", (pw or "").strip()):
        tok = raw_tok.strip()
        if not tok:
            continue
        low = tok.lower()
        if low in ("pps", "mode=pps"):
            pps_mode = True
        elif low in ("solo", "mode=solo", "x"):
            if not default_pps:
                pps_mode = False
        elif low.startswith("t=") or low.startswith("token="):
            val = tok.split("=", 1)[1].strip().upper()
            if val and val not in ("0", "WORK"):
                token_ref = val
    return pps_mode, token_ref



class PoolStats:
    def __init__(self):
        self.pool = Meter()
        self.miners: dict[str, Miner] = {}
        self.started = time.time()

    def _miner(self, address: str, create: bool):
        m = self.miners.get(address)
        if m is None and create:
            if len(self.miners) >= STATS_MAX_MINERS:
                idle = [a for a, x in self.miners.items() if not any(w.online for w in x.workers.values())]
                if not idle:
                    return None
                del self.miners[min(idle, key=lambda a: self.miners[a].last_share)]
            m = self.miners[address] = Miner()
        return m

    def _worker(self, m: Miner, name: str, now: float) -> Worker:
        if name not in m.workers and len(m.workers) >= STATS_MAX_WORKERS:
            name = "other"
        if name not in m.workers:
            m.workers[name] = Worker(now)
        return m.workers[name]

    def connect(self, address: str, name: str, diff: float):
        now = time.time()
        m = self._miner(address, True)
        if m is None:
            return None
        w = self._worker(m, name, now)
        w.online += 1
        w.since, w.difficulty = now, diff
        return w

    def disconnect(self, address: str, w: "Worker | None"):
        if w is not None and w.online > 0:
            w.online -= 1

    def share(self, address: str, w: "Worker | None", diff: float, actual: float, solution: bool):
        now = time.time()
        m = self.miners.get(address)
        self.pool.add(now, diff, solution=1 if solution else 0)
        if m is None or w is None:
            return
        for x in (m, w):
            x.meter.add(now, diff, solution=1 if solution else 0)
            x.last_share = now
            x.best = max(x.best, actual)
        m.solutions_total += 1 if solution else 0

    def reject(self, address: str | None, w: "Worker | None"):
        now = time.time()
        self.pool.add(now, rejected=1)
        m = self.miners.get(address) if address else None
        if m is not None and w is not None:
            m.meter.add(now, rejected=1)
            w.meter.add(now, rejected=1)

    def prune(self, now: float):
        self.pool.prune(now)
        for a in list(self.miners):
            m = self.miners[a]
            m.meter.prune(now)
            for n in list(m.workers):
                w = m.workers[n]
                w.meter.prune(now)
                if not w.online and not w.meter.busy():
                    del m.workers[n]
            if not m.workers and not m.meter.busy():
                del self.miners[a]

    def snapshot(self) -> dict:
        now = time.time()
        self.prune(now)

        def rates(x: Meter):
            return {"hashrate_10m": round(x.rate(now, 600)), "hashrate_1h": round(x.rate(now, 3600)), "hashrate_24h": round(x.rate(now, DAY))}

        miners = {}
        for a, m in self.miners.items():
            acc, rej, sol = m.meter.counts()
            miners[a] = {**rates(m.meter), "accepted_24h": acc, "rejected_24h": rej, "solutions_24h": sol, "solutions": m.solutions_total,
                         "best": m.best, "last_share": int(m.last_share), "history": m.meter.history(now),
                         "workers": [{"name": n, "online": w.online > 0, **rates(w.meter), "accepted_24h": w.meter.counts()[0], "rejected_24h": w.meter.counts()[1],
                                      "best": w.best, "last_share": int(w.last_share), "since": int(w.since), "difficulty": w.difficulty}
                                     for n, w in sorted(m.workers.items())]}
        acc, rej, sol = self.pool.counts()
        return {"updated": int(now), "started": int(self.started),
                "pool": {**rates(self.pool), "accepted_24h": acc, "rejected_24h": rej, "solutions_24h": sol,
                         "miners_online": sum(1 for m in self.miners.values() if any(w.online for w in m.workers.values())),
                         "workers_online": sum(w.online for m in self.miners.values() for w in m.workers.values()),
                         "miners_24h": len(self.miners), "history": self.pool.history(now)},
                "miners": miners}

    # the day's 10-minute slots survive a restart
    def state(self) -> dict:
        return {"pool": self.pool.tens, "miners": {a: {"tens": m.meter.tens, "best": m.best, "last_share": m.last_share, "solutions": m.solutions_total,
                                                       "workers": {n: {"tens": w.meter.tens, "best": w.best, "last_share": w.last_share} for n, w in m.workers.items()}}
                                                   for a, m in self.miners.items()}}

    def load(self, st: dict):
        tens = lambda d: {int(k): [float(v[0]), int(v[1]), int(v[2]), int(v[3])] for k, v in d.items()}
        self.pool.tens = tens(st.get("pool", {}))
        self.pool.first = min(self.pool.tens) * 600 if self.pool.tens else None
        for a, x in list(st.get("miners", {}).items())[:STATS_MAX_MINERS]:
            m = self.miners[a] = Miner()
            m.meter.tens, m.best, m.last_share, m.solutions_total = tens(x["tens"]), float(x["best"]), float(x["last_share"]), int(x["solutions"])
            m.meter.first = min(m.meter.tens) * 600 if m.meter.tens else None
            for n, y in list(x["workers"].items())[:STATS_MAX_WORKERS]:
                w = m.workers[n] = Worker(0)
                w.meter.tens, w.best, w.last_share = tens(y["tens"]), float(y["best"]), float(y["last_share"])
                w.meter.first = min(w.meter.tens) * 600 if w.meter.tens else None
        self.prune(time.time())


def write_json(path: str, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, separators=(",", ":"))
    os.replace(tmp, path)


class Client:
    def __init__(self, bridge: Bridge, reader, writer, default_pps: bool = False):
        self.b, self.r, self.w = bridge, reader, writer
        self.peer = writer.get_extra_info("peername")
        self.en1 = bridge.new_en1()
        self.mask = 0
        self.diff = bridge.args.share_difficulty
        self.payout = None  # (address, script_type, hash160)
        self.default_pps = default_pps
        self.pps_mode = default_pps
        self.token_id = 0
        self.ticker = "WORK"
        self.subscribed = False
        self.window = []  # share times, for vardiff
        # share difficulty in effect when each job was sent: a miner applies a new difficulty from its
        # next job, so shares on older jobs are judged by the difficulty they were mined at
        self.job_diff = {}
        self.job_bits = {}
        self.vardiff_jobs = {}
        self.vd_seq = 0
        self.submitted = False  # a share came in: the miner can no longer choose its own difficulty
        self.stats_addr = None  # the address as the miner typed it, and its worker in the pool statistics
        self.worker = None

    def send(self, obj):
        self.w.write((json.dumps(obj) + "\n").encode())

    def reply(self, mid, result=None, error=None):
        self.send({"id": mid, "result": result, "error": error})

    def notify(self, job: Job, clean: bool):
        if not (self.subscribed and self.payout):
            return
        if self.pps_mode:
            st, h160 = self.b.pps.wallet.script_type, self.b.pps.wallet.hash160
        else:
            _, st, h160 = self.payout
        bits = job.bits
        if self.token_id > 0:
            cb1 = d.TOKEN_DOMAIN + struct.pack("<I", self.token_id) + d.coinb1(self.b.args.network, st, h160)
            meta = self.b.get_token_info(self.token_id)
            if meta and meta.get("bits"):
                bits = int(meta["bits"])
        else:
            cb1 = d.coinb1(self.b.args.network, st, h160)
        self.job_diff[job.id] = self.diff
        self.job_bits[job.id] = bits
        while len(self.job_diff) > KEEP_JOBS + 2:
            old_k = next(iter(self.job_diff))
            self.job_diff.pop(old_k, None)
            self.job_bits.pop(old_k, None)
        self.send({"id": None, "method": "mining.notify", "params": [
            job.id, job.stratum_prevhash(), cb1.hex(), d.COINB2.hex(), [],
            f"{d.VERSION_BASE:08x}", f"{bits:08x}", f"{job.time:08x}", clean]})

    def set_difficulty(self, diff):
        self.diff = diff
        self.send({"id": None, "method": "mining.set_difficulty", "params": [diff]})

    async def run(self):
        ip = self.peer.split(":")[0] if isinstance(self.peer, str) else "unknown"
        max_per_ip = getattr(self.b.args, "max_clients_per_ip", 32)
        if len(self.b.clients) >= self.b.args.max_clients:
            log("refused a connection: already", len(self.b.clients), "miners (--max-clients)")
            self.w.close()
            return
        if max_per_ip > 0 and self.b._ip_counts.get(ip, 0) >= max_per_ip:
            log("refused a connection from", ip, "already", self.b._ip_counts.get(ip, 0), "connections (--max-clients-per-ip)")
            self.w.close()
            return
        self.b._ip_counts[ip] = self.b._ip_counts.get(ip, 0) + 1
        self.b.clients.add(self)
        log("miner connected", self.peer)
        try:
            # a miner that says nothing for --idle-seconds (no subscribe, no shares) is dropped
            while line := await asyncio.wait_for(self.r.readline(), self.b.args.idle_seconds):
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                try:
                    self.handle(msg)
                except Exception as e:  # a malformed request gets an error reply, never a crash
                    self.reply(msg.get("id"), False, [20, f"bad request: {type(e).__name__}", None])
                await self.w.drain()
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            self.b.clients.discard(self)
            cnt = self.b._ip_counts.get(ip, 1) - 1
            if cnt <= 0:
                self.b._ip_counts.pop(ip, None)
            else:
                self.b._ip_counts[ip] = cnt
            if self.stats_addr:
                self.b.pool.disconnect(self.stats_addr, self.worker)
            log("miner left", self.peer, self.payout[0] if self.payout else "")
            self.w.close()

    def handle(self, msg):
        mid, method, p = msg.get("id"), msg.get("method"), msg.get("params") or []
        if method == "mining.configure":
            res = {}
            if "version-rolling" in (p[0] if p else []):
                want = int((p[1] if len(p) > 1 else {}).get("version-rolling.mask", "ffffffff"), 16)
                self.mask = want & d.VERSION_ROLL_MASK
                res = {"version-rolling": True, "version-rolling.mask": f"{self.mask:08x}"}
            self.reply(mid, res)
        elif method == "mining.subscribe":
            self.subscribed = True
            self.reply(mid, [[["mining.set_difficulty", self.en1.hex()], ["mining.notify", self.en1.hex()]], self.en1.hex(), 4])
        elif method == "mining.extranonce.subscribe":
            self.reply(mid, False)
        elif method == "mining.suggest_difficulty":
            # only before the first share: re-sending it later would drop vardiff back to the floor and
            # let one connection flood the bridge with cheap shares
            want = float(p[0]) if p and isinstance(p[0], (int, float, str)) else math.nan
            if not self.submitted and math.isfinite(want):
                self.diff = max(self.b.args.min_share_difficulty, want)
            self.reply(mid, True)
        elif method == "mining.authorize":
            raw = str(p[0] if p else "")
            pw = str(p[1] if len(p) > 1 else "").strip().lower()
            parts = raw.split(".")
            user = parts[0]
            shown = typed = user
            try:
                st, h160 = decode_address(user, self.b.args.network)
            except ValueError as e:
                try:
                    if not self.b.args.accept_mainnet_addresses:
                        raise
                    # test mode: a miner set up for mainnet works unchanged; its WORK goes to the same key on regtest
                    st, h160 = decode_address(user, "mainnet")
                    user = encode_address(st, h160, self.b.args.network)
                    shown = f"{shown} (as {user} on {self.b.args.network})"
                except ValueError:
                    self.reply(mid, False, [ERR_AUTH, f"username must be a Dogecoin {self.b.args.network} address ({e})", None])
                    return
            self.pps_mode, token_ref = parse_stratum_password(str(p[1] if len(p) > 1 else ""), default_pps=self.default_pps)
            self.token_id = 0
            self.ticker = "WORK"
            w_name = worker_name(raw)
            if token_ref:
                meta = self.b.get_token_info(token_ref)
                if not meta or meta.get("token_id", 0) <= 0:
                    self.reply(mid, False, [ERR_AUTH, f"unknown DogePoW token '{token_ref}' (use password 't=TICKER' or 'pps,t=TICKER')", None])
                    return
                if self.pps_mode and int(meta.get("claim_work", 0) or 0) > 0:
                    self.reply(mid, False, [ERR_AUTH, f"PPS is not available for {meta['ticker']} (requires claim_work); use password 'x,t={meta['ticker']}' for Solo mode", None])
                    return
                self.token_id = int(meta["token_id"])
                self.ticker = str(meta["ticker"])
            self.payout = (user, st, h160)
            if self.stats_addr:
                self.b.pool.disconnect(self.stats_addr, self.worker)
            self.stats_addr = typed
            self.worker = self.b.pool.connect(typed, w_name, self.diff)
            self.reply(mid, True)
            mode_tag = f"PPS({self.ticker})" if self.pps_mode else f"SOLO({self.ticker})"
            log("miner", self.peer, mode_tag, "pays to", shown)
            self.set_difficulty(self.diff)
            if self.b.current:
                self.notify(self.b.current, clean=True)
        elif method == "mining.submit":
            self.submit(mid, p)
        else:
            self.reply(mid, None, [20, f"unsupported method {method}", None])

    def submit(self, mid, p):
        b = self.b
        if not self.payout or len(p) < 5:
            self.reply(mid, False, [ERR_AUTH, "not authorized", None])
            return
        self.submitted = True
        _, jid, en2_hex, ntime_hex, nonce_hex = p[:5]
        job = b.jobs.get(jid) or self.vardiff_jobs.get(jid)
        if not job:
            b.stats["rejected"] += 1
            b.pool.reject(self.stats_addr, self.worker)
            self.reply(mid, False, [ERR_JOB, "job not found (stale)", None])
            return
        version = d.VERSION_BASE
        if len(p) > 5 and p[5]:
            version = (d.VERSION_BASE & ~self.mask) | (int(p[5], 16) & self.mask)
        en2, ntime, nonce = bytes.fromhex(en2_hex), int(ntime_hex, 16), int(nonce_hex, 16)
        if len(en2) != 4 or not (job.time <= ntime <= job.time + 7200) or not d.version_ok(version):
            b.stats["rejected"] += 1
            b.pool.reject(self.stats_addr, self.worker)
            self.reply(mid, False, [20, "bad extranonce2, ntime or version", None])
            return
        need = min(self.diff, self.job_diff.get(jid, self.diff))
        bits = self.job_bits.get(jid, job.bits)
        if self.pps_mode:
            share_target = min((1 << 256) - 1, max(1, int(d.DIFF1_TARGET / max(need, 1e-12))))
            try:
                res = b.pps.verify_and_record_share(
                    address=self.payout[0],
                    token_id=self.token_id,
                    anchor_height=job.height,
                    anchor_hash=job.prev_internal[::-1].hex(),
                    anchor_time=job.time,
                    version=version,
                    ntime=ntime,
                    en1=self.en1,
                    en2=en2,
                    nonce=nonce,
                    bits=bits,
                    share_target=share_target,
                    source="stratum",
                    allow_prelaunch=bool(b.args.no_launch),
                )
            except ValueError as e:
                b.stats["rejected"] += 1
                b.pool.reject(self.stats_addr, self.worker)
                msg_s = str(e)
                code = ERR_DUP if "Duplicate" in msg_s else (ERR_LOW if "difficulty" in msg_s else 20)
                self.reply(mid, False, [code, msg_s, None])
                return
            b.stats["shares"] += 1
            hit = bool(res["hitBlock"])
            b.pool.share(self.stats_addr, self.worker, need, need, hit)
            if self.worker is not None:
                self.worker.difficulty = self.diff
            self.reply(mid, True)
            self.vardiff()
            if hit:
                b.stats["solutions"] += 1
                b.pps_wake.set()
                log(f"PPS SOLUTION ({self.ticker}) found by {self.payout[0]} on anchor {job.height}: {res['workHash'][:24]}... (queued for pool auto-claim)")
            return

        _, st, h160 = self.payout
        if self.token_id > 0:
            root = d.token_merkle_root(self.token_id, b.args.network, st, h160, self.en1, en2)
            full_target = d.bits_to_target(bits)
        else:
            root = d.sha256d(d.preimage(b.args.network, st, h160, self.en1, en2))
            full_target = job.target
        hdr = d.header(version, job.prev_internal, root, ntime, bits, nonce)
        h = d.work_hash(hdr)
        key = d.sha256d(hdr)
        if key in job.seen:
            b.stats["rejected"] += 1
            b.pool.reject(self.stats_addr, self.worker)
            self.reply(mid, False, [ERR_DUP, "duplicate share", None])
            return
        # a solution always counts, whatever the share difficulty
        if h > full_target and h > int(d.DIFF1_TARGET / need):
            b.stats["rejected"] += 1
            b.pool.reject(self.stats_addr, self.worker)
            self.reply(mid, False, [ERR_LOW, "low difficulty share", None])
            return
        job.seen.add(key)
        b.stats["shares"] += 1
        b.pool.share(self.stats_addr, self.worker, need, d.DIFF1_TARGET / max(h, 1), h <= full_target)
        if self.worker is not None:
            self.worker.difficulty = self.diff
        self.reply(mid, True)
        self.vardiff()
        if h <= full_target:
            b.stats["solutions"] += 1
            if self.token_id > 0:
                claim = d.op_return(d.token_claim_section(self.token_id, 1, version, job.height, ntime, self.en1, en2, nonce))
            else:
                claim = d.op_return(d.claim_section(1, version, job.height, ntime, self.en1, en2, nonce))
            entry = {
                "found": int(time.time()), "address": self.payout[0], "token_id": self.token_id, "ticker": self.ticker,
                "anchor_height": job.height,
                "anchor_hash": job.prev_internal[::-1].hex(), "version": f"{version:08x}", "time": ntime,
                "extranonce1": self.en1.hex(), "extranonce2": en2.hex(), "nonce": nonce, "bits": f"{bits:08x}",
                "work_hash": key[::-1].hex(), "header": hdr.hex(),
                "claim_outputs": [{"script": claim.hex(), "value": 0},
                                  {"script": payout_script(st, h160).hex(), "value": 1000000}],
                "claim_by_height": job.height + ref.PARAMS[b.args.network]["anchor_window"],
            }
            if b.args.broadcast:
                b.enqueue(entry)          # sent by Bridge.claimer, off the miners' connection
            else:
                b.record(entry)
                log(f"SOLUTION ({self.ticker}) for {self.payout[0]} on anchor {job.height}: {key[::-1].hex()[:24]}... (recorded, not broadcast)")

    def vardiff(self):
        now = time.time()
        self.window = [t for t in self.window if now - t < 120] + [now]
        a = self.b.args
        if len(self.window) >= 12 and now - self.window[0] > 0:
            rate = len(self.window) / (now - self.window[0])          # shares per second
            want = max(a.min_share_difficulty, self.diff * rate * a.share_seconds)
            if want > self.diff * 2 or want < self.diff / 2:
                self.set_difficulty(round(want, 8))
                self.window = []
                if self.b.current is not None:
                    self.vd_seq += 1
                    cur = self.b.current
                    vd_job = Job(f"{cur.id}v{self.vd_seq}", cur.height, cur.prev_internal[::-1].hex(), cur.time, cur.bits)
                    self.vardiff_jobs[vd_job.id] = vd_job
                    while len(self.vardiff_jobs) > 4:
                        self.vardiff_jobs.pop(next(iter(self.vardiff_jobs)), None)
                    self.notify(vd_job, clean=False)


async def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--conf", required=True, help="dogecoin.conf with rpcuser/rpcpassword")
    ap.add_argument("--rpc-url")
    ap.add_argument("--network", default="mainnet", choices=list(VERSIONS))
    ap.add_argument("--bind", default="127.0.0.1", help="0.0.0.0 to accept miners on the LAN")
    ap.add_argument("--port", type=int, default=3334)
    ap.add_argument("--difficulty", type=float, default=1000000, help="protocol difficulty (SPEC START_DIFFICULTY)")
    ap.add_argument("--share-difficulty", type=float, default=1000)
    ap.add_argument("--min-share-difficulty", type=float, help="vardiff and suggest_difficulty floor (default 1 on mainnet, 0.0001 elsewhere)")
    ap.add_argument("--share-seconds", type=float, default=10, help="vardiff aims for one share this often")
    ap.add_argument("--poll", type=float, default=2)
    ap.add_argument("--max-clients-per-ip", type=int, default=32, help="max concurrent Stratum connections per IP (B10)")
    ap.add_argument("--max-clients", type=int, default=2000, help="refuse connections beyond this many miners")
    ap.add_argument("--idle-seconds", type=float, default=600, help="drop a connection that sends nothing for this long")
    ap.add_argument("--launch", type=int, help=f"follow the protocol from this launch height (mainnet default {ref.MAINNET_LAUNCH})")
    ap.add_argument("--no-launch", action="store_true", help="mainnet test mode: ignore the launch and mine at --difficulty (solutions can't be claimed)")
    ap.add_argument("--broadcast", action="store_true", help="send each claim from the node wallet")
    ap.add_argument("--spend-real-doge", action="store_true", help="allow --broadcast on mainnet (each claim spends real DOGE)")
    ap.add_argument("--max-fee", type=float, default=1.0, help="never send a claim whose network fee is above this (DOGE)")
    ap.add_argument("--min-funding-coin", type=float, default=5.0, help="claims are paid only from wallet coins of at least this many DOGE (smaller coins may carry inscriptions or tokens)")
    ap.add_argument("--max-claims-per-block", type=int, default=20, help="claims sent per block; only MAX_PER_BLOCK (20) can count, the rest wait for the next block")
    ap.add_argument("--max-doge-per-day", type=float, default=100, help="stop sending claims once the last 24 h of claims cost this much DOGE (0 = no limit)")
    ap.add_argument("--accept-mainnet-addresses", action="store_true", help="regtest/testnet only: take a mainnet D/A address as the username (paid to the same key), so a miner set up for mainnet can be tested unchanged")
    ap.add_argument("--target-bits", help="protocol target as compact bits (overrides --difficulty), e.g. 1f400000")
    ap.add_argument("--solutions", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "solutions.jsonl"))
    ap.add_argument("--stats", help="pool statistics for the pool page, rewritten every 15 s (default: pool-stats.json next to --solutions)")
    ap.add_argument("--pps-port", type=int, default=0, help="optional dedicated Stratum port that defaults to PPS mode (0 = disabled; port 3334 also accepts PPS via password=pps)")
    ap.add_argument("--pps-http-bind", default="127.0.0.1", help="local bind address for the PPS HTTP JSON API")
    ap.add_argument("--pps-http-port", type=int, default=3335, help="local HTTP port for the PPS JSON API (0 = disabled)")
    ap.add_argument("--pps-wallet", default=os.environ.get("DOGEPOW_PPS_WALLET", pps_mod.DEFAULT_WALLET_PATH), help="path to PPS pool hot wallet JSON (outside git)")
    ap.add_argument("--pps-db", default=os.environ.get("DOGEPOW_PPS_DB", pps_mod.DEFAULT_DB_PATH), help="path to PPS SQLite accounting database")
    ap.add_argument("--pps-fee-bps", type=int, default=pps_mod.PPS_FEE_BPS, help="PPS pool fee in basis points (default 200 = 2%%)")
    ap.add_argument("--tde-url", default=os.environ.get("TDE_API", "http://127.0.0.1:8787/v1"), help="The Doginals Explorer API base URL")
    ap.add_argument("--tde-api-key", default=os.environ.get("TDE_API_KEY", ""), help="The Doginals Explorer API key")
    args = ap.parse_args()
    if not args.stats:
        args.stats = os.path.join(os.path.dirname(os.path.abspath(args.solutions)), "pool-stats.json")
    if args.min_share_difficulty is None:
        args.min_share_difficulty = 1.0 if args.network == "mainnet" else 0.0001
    if args.network == "mainnet" and args.launch is None and not args.no_launch:
        args.launch = ref.MAINNET_LAUNCH
    if args.broadcast and args.network == "mainnet" and not args.spend_real_doge:
        ap.error("--broadcast on mainnet spends real DOGE: add --spend-real-doge to confirm")
    if args.broadcast and args.network == "mainnet" and not args.launch:
        ap.error("--broadcast on mainnet needs the launch (drop --no-launch)")
    if args.accept_mainnet_addresses and args.network == "mainnet":
        ap.error("--accept-mainnet-addresses is a test mode for regtest/testnet")
    bridge = Bridge(args)
    server = await asyncio.start_server(lambda r, w: Client(bridge, r, w, default_pps=False).run(), args.bind, args.port)
    log(f"DogePoW bridge on {args.bind}:{args.port} ({args.network}), protocol difficulty {args.difficulty:g}; solutions -> {args.solutions}")
    tasks = [server.serve_forever(), bridge.watch_tip(), bridge.claimer(), bridge.stats_writer(), bridge.pps_auto_claimer()]
    extra_servers = []
    if args.pps_port > 0:
        pps_stratum = await asyncio.start_server(lambda r, w: Client(bridge, r, w, default_pps=True).run(), args.bind, args.pps_port)
        extra_servers.append(pps_stratum)
        tasks.append(pps_stratum.serve_forever())
        log(f"DogePoW PPS Stratum listener on {args.bind}:{args.pps_port}")
    if args.pps_http_port > 0:
        pps_http = await pps_mod.start_pps_http_server(bridge.pps, args.pps_http_bind, args.pps_http_port, get_block_info=bridge.get_block_info, on_solution_found=bridge.pps_wake.set)
        extra_servers.append(pps_http)
        tasks.append(pps_http.serve_forever())
        log(f"DogePoW PPS HTTP API on http://{args.pps_http_bind}:{args.pps_http_port}")
    try:
        async with server:
            await asyncio.gather(*tasks)
    finally:
        for s in extra_servers:
            s.close()


if __name__ == "__main__":
    asyncio.run(main())
