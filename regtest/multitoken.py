"""Multi-token DogePoW tests (SPEC.md sections 9-15) on a synthetic regtest chain: no node needed.
Checks DEPLOY, TOKEN_CLAIM, TOKEN_EDICT/POINTER, SWAP, POOL_ADD, POOL_REMOVE, the mint-out auto-pool,
adversarial cases and block undo, and writes vectors/multitoken.json (the chain and the reference
indexer's result) for the Rust indexer.

  python regtest/multitoken.py            # run the checks
  python regtest/multitoken.py --write    # also rewrite vectors/multitoken.json
"""
import hashlib, json, os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
import dogepow as d
import indexer as ref

NET = "regtest"
W = 10**8
LAUNCH = 100
fails = []
def check(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what, flush=True)
    if not cond:
        fails.append(what)

def p2pkh(tag: int) -> bytes:
    return b"\x76\xa9\x14" + bytes([tag]) * 20 + b"\x88\xac"
def p2sh(tag: int) -> bytes:
    return b"\xa9\x14" + bytes([tag]) * 20 + b"\x87"
A, Bs, C, P = p2pkh(0xA1), p2pkh(0xB2), p2pkh(0xC3), p2sh(0xD4)
PLAIN = lambda s=A, sats=100_000: (sats, s)

def opret(*sections, raw=None):
    body = d.MAGIC + bytes([d.PROTOCOL_VERSION]) + (raw if raw is not None else b"".join(sections))
    push = bytes([len(body)]) if len(body) < 0x4C else bytes([0x4C, len(body)])
    return b"\x6a" + push + body

# ---------- synthetic chain ----------
anchors = {}
blocks = []   # {"height", "tx": [...]}
_n = [0]
def block_hash(h):
    return hashlib.sha256(f"dogepow-multitoken-block-{h}".encode()).hexdigest()
def block_time(h):
    return 1_700_000_000 + 60 * h

class Chain:
    def __init__(self):
        self.h = LAUNCH - 1
        self.pending = []
        self.fund = 0
    def tx(self, inputs, outputs, label):
        """outputs: [(sats, script)]"""
        _n[0] += 1
        txid = hashlib.sha256(f"tx-{_n[0]}-{label}".encode()).hexdigest()
        self.pending.append({"txid": txid, "inputs": list(inputs), "outputs": [s.hex() for _, s in outputs], "label": label})
        return txid
    def coin(self):
        """A fresh funding outpoint that never carried anything."""
        self.fund += 1
        return f"{hashlib.sha256(f'fund-{self.fund}'.encode()).hexdigest()}:0"
    def mine(self, n=1):
        for _ in range(n):
            self.h += 1
            anchors[self.h] = (block_hash(self.h), block_time(self.h))
            blocks.append({"height": self.h, "tx": [{"txid": hashlib.sha256(f"cb-{self.h}".encode()).hexdigest(), "coinbase": True, "inputs": [], "outputs": [p2pkh(0x01).hex()]}] + self.pending})
            self.pending = []

ch = Chain()
# blocks before launch are not indexed; anchors start at LAUNCH
for h in range(LAUNCH - 5, LAUNCH):
    pass

def solve(anchor_h, script, target, token=None, need=None, reject_below=None):
    pay = ref.payout_of(script)
    ahash, atime = anchors[anchor_h]
    en1 = hashlib.sha256(f"en1-{_n[0]}-{anchor_h}-{token}-{target}".encode()).digest()[:4]
    en2 = hashlib.sha256(f"en2-{_n[0]}-{anchor_h}-{token}-{target}".encode()).digest()[:4]
    if token is None:
        root = d.sha256d(d.preimage(NET, pay[0], pay[1], en1, en2))
    else:
        root = d.token_merkle_root(token, NET, pay[0], pay[1], en1, en2)
    t = atime + 10
    head = struct.pack("<I", d.VERSION_BASE) + bytes.fromhex(ahash)[::-1] + root + struct.pack("<II", t, d.target_to_bits(target))
    for nonce in range(1 << 32):
        hh = int.from_bytes(hashlib.sha256(hashlib.sha256(head + struct.pack("<I", nonce)).digest()).digest(), "little")
        if hh <= (target if need is None else need) and (reject_below is None or hh > reject_below):
            return dict(version=d.VERSION_BASE, anchor=anchor_h, time=t, en1=en1, en2=en2, nonce=nonce)
    raise RuntimeError("no solution")

def claim(out, s):
    return d.claim_section(out, s["version"], s["anchor"], s["time"], s["en1"], s["en2"], s["nonce"])
def tclaim(tid, out, s):
    return d.token_claim_section(tid, out, s["version"], s["anchor"], s["time"], s["en1"], s["en2"], s["nonce"])
def deploy(ticker, div=0, per=100, mx=4, sd=1, halv=0, cw=0):
    return d.deploy_section(ticker, div, per * W if isinstance(per, int) else per, mx, sd, halv, cw)

# ---------- build ----------
ch.mine(1)   # LAUNCH
assert ch.h == LAUNCH
T0 = ref.rounded(ref.PARAMS[NET]["start_target"])

# WORK claims to fund deploys: 100 WORK per claim, at most 20 claims a block, so 40 claims over two
# blocks (4,000 WORK) while the reward is still 100 WORK (the regtest halving is every 50 claims).
# Deploy locks are 1,000 / 500 / 100 / 50 / 10 WORK (10 / 5 / 1 / 0.5 / 0.1 claims), so the 1-char
# ticker "X" (1,000 WORK = 10 claims) is funded directly on regtest.
work_coins = []
for blk, count in enumerate((20, 20)):
    for i in range(count):
        s = solve(LAUNCH + blk, A, T0)
        work_coins.append(ch.tx([ch.coin()], [(0, opret(claim(1, s))), (1_000_000, A)], f"work claim {blk * 20 + i}") + ":1")
    ch.mine(1)   # LAUNCH+1, LAUNCH+2
R = ref.PARAMS[NET]["reward"]

ids = {}
# DEPLOY: valid deploys of several ticker lengths, and failures
t_dep = {}
t_dep["DOGE"] = ch.tx(work_coins[0:6] + [ch.coin()], [(0, opret(deploy("DOGE", div=2, per=100, mx=3, sd=1, halv=0, cw=0))), PLAIN(A)], "deploy DOGE")
t_dep["X"] = ch.tx(work_coins[6:16] + [ch.coin()], [(0, opret(deploy("X", per=50, mx=2, sd=1, halv=0, cw=0))), PLAIN(A)], "deploy X")
t_dep["FEE"] = ch.tx(work_coins[16:19] + [ch.coin()], [(0, opret(deploy("FEE", per=200, mx=2, sd=1, halv=0, cw=10 * W))), PLAIN(A)], "deploy FEE")
t_dep["HALF"] = ch.tx(work_coins[19:25] + [ch.coin()], [(0, opret(deploy("HALF", per=1_000_000_000, mx=10, sd=1, halv=1, cw=0))), PLAIN(A)], "deploy HALF")
# failures
t_dup = ch.tx(work_coins[25:31] + [ch.coin()], [(0, opret(deploy("DOGE"))), PLAIN(A)], "duplicate ticker")
t_res = ch.tx([ch.coin()], [(0, opret(deploy("WORK"))), PLAIN(A)], "reserved WORK")
t_bad = ch.tx([ch.coin()], [(0, opret(deploy("bad"))), PLAIN(A)], "lowercase ticker")
t_poor = ch.tx([ch.coin()], [(0, opret(deploy("POOR"))), PLAIN(A)], "no WORK for deploy")
t_len = ch.tx([ch.coin()], [(0, opret(raw=bytes([4, 13]) + b"A" * 13 + bytes([0]) + b"\x01\x01\x01\x00\x00")), PLAIN(A)], "ticker length 13")
t_div = ch.tx([work_coins[31], ch.coin()], [(0, opret(deploy("DIVV", div=9))), PLAIN(A)], "divisibility 9")
t_ovf = ch.tx([ch.coin()], [(0, opret(d.deploy_section("OVFF", 0, (1 << 64) - 1, 1, 1, 0, 0))), PLAIN(A)], "max_supply + 10% floor > u64")
ch.mine(1)   # LAUNCH+2

def replay():
    ix = ref.Indexer(NET, LAUNCH, lambda h: anchors[h])
    for b in blocks:
        ix.apply_block({"height": b["height"], "tx": [{"txid": t["txid"], "vin": [{"coinbase": "00"}] if t.get("coinbase") else [{"txid": i.split(":")[0], "vout": int(i.split(":")[1])} for i in t["inputs"]],
                                                       "vout": [{"scriptPubKey": {"hex": s}} for s in t["outputs"]]} for t in b["tx"]]})
    return ix

ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
def dep(txid):
    return (ev.get(txid, {}).get("deploys") or [{}])[0]
check(dep(t_dep["DOGE"]).get("valid") and dep(t_dep["DOGE"])["token"] == 1, "DEPLOY DOGE gets token_id 1")
check(dep(t_dep["X"]).get("token") == 2 and dep(t_dep["FEE"]).get("token") == 3 and dep(t_dep["HALF"]).get("token") == 4, "later deploys get ids 2, 3, 4 in chain order")
check(dep(t_dep["DOGE"]).get("cost") == 50 * W, "4-character ticker costs 50 WORK")
check(dep(t_dep["X"]).get("cost") == 1_000 * W, "1-character ticker costs 1,000 WORK")
check([ref.mt.deploy_cost(n, 100 * W) for n in (1, 2, 3, 4, 5, 12)] == [1_000 * W, 500 * W, 100 * W, 50 * W, 10 * W, 10 * W], "deploy locks by ticker length on regtest (100 WORK a claim): 1,000 / 500 / 100 / 50 / 10 WORK")
check([ref.mt.deploy_cost(n, ref.PARAMS["mainnet"]["reward"]) for n in (1, 2, 3, 4, 5, 12)] == [25_000 * W, 12_500 * W, 2_500 * W, 1_250 * W, 250 * W, 250 * W], "mainnet (2,500 WORK a claim): 25,000 / 12,500 / 2,500 / 1,250 / 250 WORK")
check(ix.tokens[1]["pool_work"] == 50 * W, "the deploy cost is locked in the token's pool_work")
check(ix.balances.get(t_dep["DOGE"] + ":1") == 6 * R - 50 * W, "the rest of the deploy input's WORK goes to the first plain output")
check(dep(t_dup).get("reason") == "ticker already deployed", "duplicate ticker refused")
check(dep(t_res).get("reason") == "WORK is reserved", "WORK reserved")
check(dep(t_bad).get("reason", "").startswith("ticker must"), "lowercase ticker refused")
check(dep(t_poor).get("reason") == "not enough WORK", "deploy without WORK refused")
check("ticker length" in ev.get(t_len, {}).get("malformed", ""), "ticker length 13 is malformed")
check(dep(t_div).get("reason") == "divisibility above 8", "divisibility 9 refused")
check(dep(t_ovf).get("reason") == "max supply above 2^64-1", "max_supply + 10% pool floor > 2^64-1 refused")
check(len(ix.tokens) == 4, "only the 4 valid deploys exist")

# ---------- TOKEN_CLAIM, TOKEN_EDICT, POINTER ----------
def tt(tid):
    return ix.tokens[tid]["targets"][-1]

ix = replay()
TT = {tid: ix.tokens[tid]["targets"][0] for tid in ix.tokens}
anchor = ch.h   # LAUNCH+2
tc = {}
s_doge = solve(anchor, A, TT[1], token=1)
tc["doge"] = ch.tx([ch.coin()], [(0, opret(tclaim(1, 1, s_doge))), PLAIN(A)], "token claim DOGE")
# the same proof bytes re-used for another token, and a WORK-style proof offered as a token claim
tc["cross"] = ch.tx([ch.coin()], [(0, opret(tclaim(3, 1, s_doge))), PLAIN(A)], "DOGE proof offered for FEE")
s_work = solve(anchor, A, TT[1], token=None)
tc["workproof"] = ch.tx([ch.coin()], [(0, opret(tclaim(1, 1, s_work))), PLAIN(A)], "WORK proof offered for DOGE")
s_tok_as_work = solve(anchor, A, T0, token=1)
tc["tokaswork"] = ch.tx([ch.coin()], [(0, opret(claim(1, s_tok_as_work))), PLAIN(A)], "DOGE proof offered as WORK claim")
tc["unknown"] = ch.tx([ch.coin()], [(0, opret(tclaim(9, 1, s_doge))), PLAIN(A)], "claim for token 9")
tc["zero"] = ch.tx([ch.coin()], [(0, opret(tclaim(0, 1, s_doge))), PLAIN(A)], "claim for token 0")
s_pre = solve(LAUNCH, A, TT[1], token=1)
tc["predeploy"] = ch.tx([ch.coin()], [(0, opret(tclaim(1, 1, s_pre))), PLAIN(A)], "DOGE claim anchored before deploy_height")
# FEE token: claim_work = 10 WORK
s_fee = solve(anchor, Bs, TT[3], token=3)
tc["fee_poor"] = ch.tx([ch.coin()], [(0, opret(tclaim(3, 1, s_fee))), PLAIN(Bs)], "FEE claim without WORK")
tc["fee_ok"] = ch.tx([work_coins[32], ch.coin()], [(0, opret(tclaim(3, 1, s_fee))), PLAIN(Bs)], "FEE claim with WORK")
# HALF: halving every claim
s_half = solve(anchor, C, TT[4], token=4)
tc["half1"] = ch.tx([ch.coin()], [(0, opret(tclaim(4, 1, s_half))), PLAIN(C)], "HALF claim 1")
ch.mine(1)   # LAUNCH+3
s_half2 = solve(ch.h, C, TT[4], token=4)
tc["half2"] = ch.tx([ch.coin()], [(0, opret(tclaim(4, 1, s_half2))), PLAIN(C)], "HALF claim 2")
tc["dup"] = ch.tx([ch.coin()], [(0, opret(tclaim(1, 1, s_doge))), PLAIN(A)], "DOGE solution claimed again")
ch.mine(1)   # LAUNCH+4

ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
def tcl(txid, i=0):
    return (ev.get(txid, {}).get("token_claims") or [{}] * 9)[i]
check(tcl(tc["doge"]).get("valid") and tcl(tc["doge"])["amount"] == 100 * W, "TOKEN_CLAIM DOGE mints 100 DOGE (base units)")
check(ix.tok_bal[1].get(tc["doge"] + ":1") == 100 * W, "the DOGE reward sits on output 1")
check(tcl(tc["cross"]).get("reason") == "work above target", "a DOGE proof offered for FEE is rejected")
check(tcl(tc["workproof"]).get("reason") == "work above target", "a WORK proof offered as a DOGE claim is rejected")
check((ev.get(tc["tokaswork"], {}).get("claim") or {}).get("valid") is False, "a DOGE proof offered as a WORK claim is rejected")
check(tcl(tc["unknown"]).get("reason") == "no such token" and tcl(tc["zero"]).get("reason") == "no such token", "claims for unknown tokens and token 0 are rejected")
check(tcl(tc["predeploy"]).get("reason") == "anchor outside the window", "TOKEN_CLAIM anchored before deploy_height is rejected (no premining)")
check(tcl(tc["fee_poor"]).get("reason") == "not enough WORK for the claim fee", "claim_work > 0: claim without WORK refused")
check(tcl(tc["fee_ok"]).get("valid") is True and ix.tokens[3]["pool_work"] == 100 * W + 10 * W, "claim_work > 0: 10 WORK moves from the inputs into pool_work")
check(tcl(tc["half1"]).get("amount") == 1_000_000_000 * W and tcl(tc["half2"]).get("amount") == 500_000_000 * W, "halving_claims 1 halves the reward every claim")
check(tcl(tc["dup"]).get("reason") == "solution already claimed", "a token solution cannot be claimed twice")

# ---------- DOGE: mine it out (max_claims 3), transfers, auto-pool ----------
doge_coins = [tc["doge"] + ":1"]
for i in range(2):
    s = solve(ch.h, A, TT[1], token=1)
    doge_coins.append(ch.tx([ch.coin()], [(0, opret(tclaim(1, 1, s))), PLAIN(A)], f"DOGE claim more {i}") + ":1")
s_extra = solve(ch.h, A, TT[1], token=1)
t_minted_out = ch.tx([ch.coin()], [(0, opret(tclaim(1, 1, s_extra))), PLAIN(A)], "DOGE claim after mint-out")
# transfers in the same block as the claims: nothing yet (claims confirm in this block)
ch.mine(1)   # LAUNCH+5
# TOKEN_EDICT: move 30 DOGE of the first DOGE coin to output 2, rest by POINTER to output 3
t_ted = ch.tx([doge_coins[0], ch.coin()], [(0, opret(d.token_edict_section(1, 2, 30 * W), bytes([d.SEC_POINTER]) + d.varint(3))), PLAIN(A), PLAIN(Bs), PLAIN(C)], "DOGE edict + pointer")
# legacy WORK message spending a DOGE coin with a POINTER: the pointer routes every token
t_legptr = ch.tx([doge_coins[1], ch.coin()], [(0, opret(bytes([d.SEC_POINTER]) + d.varint(2))), PLAIN(A), PLAIN(Bs)], "legacy pointer routes DOGE")
# no message: DOGE follows the coin to the first plain output
t_nomsg = ch.tx([doge_coins[2]], [PLAIN(C)], "DOGE no message")
# TOKEN_EDICT naming a token that does not exist is ignored; the DOGE moves by default
ch.mine(1)   # LAUNCH+6
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
check(ix.tokens[1]["claims"] == 3 and ix.tokens[1]["minted"] == 300 * W, "DOGE minted out after 3 claims")
check(tcl(t_minted_out).get("reason") == "token minted out", "a claim after mint-out is rejected")
opened = [e for e in ix.events if e.get("pool_opened")]
check(len(opened) == 1 and opened[0]["pool_opened"][0]["token"] == 1 and opened[0]["pool_opened"][0]["floor"] == 30 * W, "mint-out opens the DOGE pool with a 10% floor (30 DOGE)")
check(ix.tokens[1]["pool_open"] and ix.tokens[1]["pool_work"] == 50 * W and ix.tokens[1]["pool_token"] == 30 * W, "pool reserves: 50 WORK and 30 DOGE")
import math
check(ix.tokens[1]["locked_lp"] == math.isqrt(50 * W * 30 * W) and ix.tokens[1]["lp_total"] == ix.tokens[1]["locked_lp"], "locked LP = isqrt(pool_work * pool_token)")
e1 = ev.get(t_ted, {})
check(e1.get("tokens_out") == {"1": {"2": 30 * W, "3": 70 * W}}, "TOKEN_EDICT 30 DOGE to output 2, rest by pointer to output 3")
e2 = ev.get(t_legptr, {})
check(e2.get("tokens_out") == {"1": {"2": 100 * W}}, "a legacy POINTER routes DOGE to output 2")
check(ix.tok_bal[1].get(t_nomsg + ":0") == 100 * W, "no message: DOGE goes to the first plain output")

# ---------- SWAP ----------
sw = {}
sw["closed"] = ch.tx([work_coins[32], ch.coin()], [(0, opret(d.swap_section(4, 0, 10 * W, 0, 1))), PLAIN(A)], "swap on closed pool")
sw["w2t"] = ch.tx([work_coins[33], ch.coin()], [(0, opret(d.swap_section(1, 0, 50 * W, 0, 1))), PLAIN(A)], "swap WORK to DOGE")
ch.mine(1)   # LAUNCH+7
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
pw, pt = 50 * W, 30 * W
eff = 50 * W * 99 // 100
exp_out = eff * pt // (pw + eff)
r = (ev.get(sw["w2t"], {}).get("swaps") or [{}])[0]
check(r.get("ok") and r.get("amount_out") == exp_out, f"SWAP WORK to DOGE: out = {exp_out} (1% fee integer math)")
check(ix.tok_bal[1].get(sw["w2t"] + ":1") == exp_out, "swap output DOGE credited to output 1")
check((ev.get(sw["closed"], {}).get("swaps") or [{}])[0].get("reason") == "pool not open", "swap on a closed pool refused")
pw2, pt2 = ix.tokens[1]["pool_work"], ix.tokens[1]["pool_token"]
check(pw2 == pw + 50 * W and pt2 == pt - exp_out, "pool reserves updated after WORK to DOGE swap")
# TOKEN to WORK, slippage, too much
doge_held = t_ted + ":2"   # 30 DOGE
sw["slip"] = ch.tx([doge_held and (t_ted + ":2"), ch.coin()], [(0, opret(d.swap_section(1, 1, 10 * W, 10_000 * W, 1))), PLAIN(A)], "swap slippage")
sw["t2w"] = ch.tx([t_ted + ":3", ch.coin()], [(0, opret(d.swap_section(1, 1, 10 * W, 0, 1))), PLAIN(A)], "swap DOGE to WORK")
sw["poor"] = ch.tx([ch.coin()], [(0, opret(d.swap_section(1, 0, 10 * W, 0, 1))), PLAIN(A)], "swap without WORK")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
eff2 = 10 * W * 99 // 100
exp2 = eff2 * pw2 // (pt2 + eff2)
check((ev.get(sw["slip"], {}).get("swaps") or [{}])[0].get("reason") == "below min_out", "slippage guard: below min_out refused")
r = (ev.get(sw["t2w"], {}).get("swaps") or [{}])[0]
check(r.get("ok") and r.get("amount_out") == exp2, "SWAP DOGE to WORK exact integer math")
check(ix.balances.get(sw["t2w"] + ":1") == exp2, "WORK from the swap credited to output 1")
check((ev.get(sw["poor"], {}).get("swaps") or [{}])[0].get("reason") == "not enough input", "swap without input refused")
check(ix.tok_bal[1].get(sw["slip"] + ":1") == 30 * W and (t_ted + ":2") not in ix.tok_bal[1], "slippage failure leaves the DOGE input untouched: all 30 DOGE go to the first plain output")

# ---------- POOL_ADD / POOL_REMOVE ----------
# Early POOL_ADD before mint-out MUST be rejected so nobody can drain the deploy_cost WORK lock
half_coin = tc["half1"] + ":1"
add_src_work = t_dep["HALF"] + ":1"   # change from HALF deploy
pa = {}
pa["early"] = ch.tx([half_coin, add_src_work, ch.coin()], [(0, opret(d.pool_add_section(4, 100 * W, 500_000_000 * W, 0, 1))), PLAIN(A)], "early POOL_ADD on HALF refused")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
r = (ev.get(pa["early"], {}).get("pool_adds") or [{}])[0]
check(not r.get("ok") and r.get("reason") == "pool opens at mint-out", "early POOL_ADD before mint-out is rejected (deploy lock protected)")
check(not ix.tokens[4]["pool_open"] and ix.tokens[4]["pool_work"] == 50 * W and ix.tokens[4]["lp_total"] == 0, "HALF deploy lock (50 WORK) stays untouched")

# Add liquidity proportionally to the auto-opened DOGE pool (token 1), with excess DOGE refunded via POINTER(2)
doge_res_w_before = ix.tokens[1]["pool_work"]
doge_res_t_before = ix.tokens[1]["pool_token"]
doge_lp_before = ix.tokens[1]["lp_total"]
pa["prop"] = ch.tx([t_dep["DOGE"] + ":1", sw["slip"] + ":1", ch.coin()], [(0, opret(d.pool_add_section(1, 10 * W, 30 * W, 0, 1), bytes([d.SEC_POINTER]) + d.varint(2))), PLAIN(A), PLAIN(Bs)], "proportional add to DOGE pool")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
r = (ev.get(pa["prop"], {}).get("pool_adds") or [{}])[0]
exp_lp = min((10 * W * doge_lp_before) // doge_res_w_before, (30 * W * doge_lp_before) // doge_res_t_before)
check(r.get("ok") and not r.get("opened") and r.get("lp") == exp_lp and r.get("used_work") > 0 and r.get("used_token") > 0, f"proportional POOL_ADD on open DOGE pool mints {exp_lp} LP")
check(ix.lp_bal.get(1, {}).get(pa["prop"] + ":1") == exp_lp, "LP shares sit on output 1 (UTXO-based)")
check(ix.tok_bal[1].get(pa["prop"] + ":2", 0) == 30 * W - r.get("used_token", 0), "excess DOGE refunded by pointer to output 2")
# remove half the user's LP
lp_coin = pa["prop"] + ":1"
lp_have = ix.lp_bal[1].get(lp_coin)
pr = ch.tx([lp_coin, ch.coin()], [(0, opret(d.pool_remove_section(1, lp_have // 2, 0, 0, 1), bytes([d.SEC_POINTER]) + d.varint(2))), PLAIN(A), PLAIN(A)], "remove half user LP")
pr_bad = ch.tx([ch.coin()], [(0, opret(d.pool_remove_section(1, 10**15, 0, 0, 1))), PLAIN(A)], "remove too much LP")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
r = (ev.get(pr, {}).get("pool_removes") or [{}])[0]
check(r.get("ok") and r.get("work_out", 0) > 0 and r.get("token_out", 0) > 0, "POOL_REMOVE returns WORK and DOGE pro rata")
check(ix.balances.get(pr + ":1") == r.get("work_out", 0) and ix.tok_bal[1].get(pr + ":1") == r.get("token_out", 0), "removed amounts credited to output 1")
check(ix.lp_bal[1].get(pr + ":2") == lp_have - (lp_have // 2), "remaining LP routed to pointer output 2")
check((ev.get(pr_bad, {}).get("pool_removes") or [{}])[0].get("reason") == "not enough LP", "removing more LP than held refused")
# LP moves with the coin when there is no message
mv = ch.tx([pr + ":2"], [PLAIN(C)], "LP moves")
ch.mine(1)
ix = replay()
check(ix.lp_bal[1].get(mv + ":0", 0) == lp_have - (lp_have // 2), "LP shares follow the coin to the first plain output")

# ---------- malformed and adversarial messages ----------
bad = {}
bad["unknown_token_edict_ok"] = None
bad["dir"] = ch.tx([ch.coin()], [(0, opret(bytes([7, 1, 2, 1, 0, 1]))), PLAIN(A)], "swap direction 2")
bad["trunc"] = ch.tx([ch.coin()], [(0, opret(bytes([8, 1, 1]))), PLAIN(A)], "truncated pool add")
bad["sect0a"] = ch.tx([ch.coin()], [(0, opret(bytes([0x0A]))), PLAIN(A)], "unknown section 10")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
check("direction" in ev.get(bad["dir"], {}).get("malformed", ""), "SWAP direction 2 is malformed")
check("truncated" in ev.get(bad["trunc"], {}).get("malformed", ""), "truncated POOL_ADD is malformed")
check(ev.get(bad["sect0a"], {}).get("malformed") == "unknown section 10", "section 0x0a stays unknown")

# ---------- undo / reorg ----------
tip = ix.height
snap_tip = json.dumps(ix.multi_summary(), sort_keys=True)
full = replay()
st_before = None
# roll back two blocks, then replay them: state must match
full.rollback(tip - 2)
check(full.height == tip - 2, "rollback moves the tip back two blocks")
for b in blocks:
    if tip - 2 < b["height"] <= tip:
        full.apply_block({"height": b["height"], "tx": [{"txid": t["txid"], "vin": [{"coinbase": "00"}] if t.get("coinbase") else [{"txid": i.split(":")[0], "vout": int(i.split(":")[1])} for i in t["inputs"]],
                                                         "vout": [{"scriptPubKey": {"hex": s}} for s in t["outputs"]]} for t in b["tx"]]})
check(json.dumps(full.multi_summary(), sort_keys=True) == snap_tip and full.events == ix.events and full.balances == ix.balances, "re-applying the undone blocks restores the same state and events")
# undo across the mint-out pool opening and deploys, back to launch
full.rollback(LAUNCH)
check(full.height == LAUNCH and not full.tokens and not full.balances, "rollback to the launch block clears tokens and balances")

# ---------- OP_RETURN sizes ----------
big = d.deploy_section("A" * 12, 8, U := (1 << 64) - 1, U, U, U, U)
check(len(d.MAGIC) + 1 + len(big) <= 80, f"largest DEPLOY payload is {4 + len(big)} bytes")
sizes = {
 "DEPLOY": 4 + len(big),
 "TOKEN_CLAIM": 4 + len(d.token_claim_section(U, 1, 0, 0, 0, bytes(4), bytes(4), 0)),
 "TOKEN_EDICT": 4 + len(d.token_edict_section(U, U, U)),
 "SWAP": 4 + len(d.swap_section(U, 1, U, U, U)),
 "POOL_ADD": 4 + len(d.pool_add_section(U, U, U, U, U)),
 "POOL_REMOVE": 4 + len(d.pool_remove_section(U, U, U, U, U)),
}
for k, v in sizes.items():
    check(v <= 80, f"largest {k} payload is {v} bytes")

# ---------- protocol-locked liquidity protection ----------
ix = replay()
doge_user_lp_coins = [op for op, v in ix.lp_bal.get(1, {}).items() if v]
doge_user_lp_sum = sum(ix.lp_bal[1][op] for op in doge_user_lp_coins)
check(doge_user_lp_sum > 0 and ix.tokens[1]["lp_total"] == ix.tokens[1]["locked_lp"] + doge_user_lp_sum, "DOGE pool total LP = locked_lp + user LP")
pr_all = ch.tx(doge_user_lp_coins + [ch.coin()], [(0, opret(d.pool_remove_section(1, doge_user_lp_sum, 0, 0, 1))), PLAIN(A)], "remove all user DOGE LP")
pr_locked = ch.tx([ch.coin()], [(0, opret(d.pool_remove_section(1, 1, 0, 0, 1))), PLAIN(A)], "remove protocol-locked DOGE LP")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
r = (ev.get(pr_all, {}).get("pool_removes") or [{}])[0]
check(r.get("ok") and r.get("work_out", 0) > 0 and r.get("token_out", 0) > 0, "user can remove 100% of their own LP")
check((ev.get(pr_locked, {}).get("pool_removes") or [{}])[0].get("reason") == "not enough LP", "protocol-locked DOGE liquidity cannot be removed")
check(ix.tokens[1]["pool_open"] and ix.tokens[1]["lp_total"] == ix.tokens[1]["locked_lp"] and not ix.lp_bal.get(1), "auto-opened DOGE pool stays open with its locked liquidity intact")
sw_closed2 = ch.tx([ch.coin()], [(0, opret(d.swap_section(4, 0, 1 * W, 0, 1))), PLAIN(A)], "swap on unopened HALF pool")
ch.mine(1)
ix = replay()
ev = {e.get("txid"): e for e in ix.events if "txid" in e}
check((ev.get(sw_closed2, {}).get("swaps") or [{}])[0].get("reason") == "pool not open", "swap on the unopened HALF pool refused")

# ---------- vectors ----------
def result(ix):
    return {"summary": ix.summary(), "balances": dict(sorted(ix.balances.items())), "events": ix.events, "multi": ix.multi_summary()}
vec = {"description": "Multi-token DogePoW synthetic regtest chain and the reference indexer's result (SPEC sections 9-15).",
       "network": NET, "launch": LAUNCH,
       "anchors": {str(h): {"hash": v[0], "time": v[1]} for h, v in sorted(anchors.items())},
       "blocks": [{"height": b["height"], "tx": [{"txid": t["txid"], "coinbase": bool(t.get("coinbase")), "inputs": t["inputs"], "outputs": t["outputs"], "label": t.get("label", "coinbase")} for t in b["tx"]]} for b in blocks],
       "expected": result(replay()),
       "labels": {t["txid"]: t["label"] for b in blocks for t in b["tx"] if "label" in t},
       "max_payload_bytes": sizes}
if "--write" in sys.argv:
    with open(os.path.join(HERE, "..", "vectors", "multitoken.json"), "w", newline="\n") as f:
        json.dump(vec, f, indent=1, sort_keys=True)
        f.write("\n")
    print("wrote vectors/multitoken.json")
else:
    vp = os.path.join(HERE, "..", "vectors", "multitoken.json")
    if os.path.exists(vp):
        check(json.load(open(vp)) == json.loads(json.dumps(vec)), "vectors/multitoken.json matches the reference indexer")

print(f"\n{'PASS' if not fails else 'FAIL'}: {len(fails)} failed check(s)")
sys.exit(1 if fails else 0)