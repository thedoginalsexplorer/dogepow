"""DogePoW multi-token and pool sections (SPEC.md sections 9-15): DEPLOY, TOKEN_CLAIM, TOKEN_EDICT,
SWAP, POOL_ADD and POOL_REMOVE, mixed with the WORK sections CLAIM, EDICT and POINTER.
"""
import copy, math, struct
import dogepow as d
from dogepow import varint

STATE_ATTRS = ("height", "balances", "claims", "minted", "burned", "seen", "targets", "epoch_claims", "events",
               "tokens", "by_ticker", "tok_bal", "lp_bal")


class Multi:
    """Mixin: the multi-token ledger and block undo. Mixed into indexer.Indexer."""

    def init_multi(self):
        self.tokens: dict[int, dict] = {}       # token_id -> token record (id 0 is WORK, kept in the legacy fields)
        self.by_ticker: dict[str, int] = {}
        self.tok_bal: dict[int, dict[str, int]] = {}   # token_id -> {"txid:vout": base units}
        self.lp_bal: dict[int, dict[str, int]] = {}    # token_id -> {"txid:vout": LP shares}
        self._undo: dict[int, dict] = {}
        self.block_claims_by_token: dict[int, int] = {}

    # ---------- undo / reorg ----------

    def snapshot(self) -> dict:
        return {a: copy.deepcopy(getattr(self, a)) for a in STATE_ATTRS}

    def restore(self, snap: dict):
        for a in STATE_ATTRS:
            setattr(self, a, copy.deepcopy(snap[a]))

    def undo_depth(self) -> int:
        return len(self._undo)

    def rollback(self, height: int | None = None):
        """Take back the last block, or every block above "height". Returns the new tip height."""
        if height is None:
            height = self.height - 1
        if height >= self.height:
            return self.height
        if height + 1 not in self._undo:
            raise ValueError(f"no undo saved for block {height + 1}: the indexer keeps undo for {len(self._undo)} blocks")
        snap = self._undo[height + 1]
        self.restore(snap)
        for h in [h for h in self._undo if h > height + 1]:
            del self._undo[h]
        return self.height

    # ---------- tokens ----------

    def tok_start_target(self, start_difficulty: int) -> int:
        from indexer import rounded
        return rounded(min(self.p["max_target"] // start_difficulty, self.p["max_target"]))

    def tok_target_for_anchor(self, tok: dict, h: int) -> int | None:
        e = self.epoch_of(h)
        return tok["targets"][e] if 0 <= e < len(tok["targets"]) else None

    def tok_claim_target(self, tok, anchor, height):
        a, c = self.tok_target_for_anchor(tok, anchor), self.tok_target_for_anchor(tok, height)
        return None if a is None or c is None else min(a, c)

    @staticmethod
    def tok_reward(tok: dict) -> int:
        h = tok["halving_claims"]
        if h == 0:
            return tok["per_claim"]
        k = tok["claims"] // h
        return tok["per_claim"] >> k if k < 64 else 0

    def token_view(self, tid: int) -> dict:
        t = self.tokens[tid]
        minted_out = t["claims"] >= t["max_claims"]
        return {"id": tid, "ticker": t["ticker"], "divisibility": t["divisibility"], "per_claim": t["per_claim"],
                "max_claims": t["max_claims"], "max_supply": t["per_claim"] * t["max_claims"], "start_difficulty": t["start_difficulty"],
                "halving_claims": t["halving_claims"], "claim_work": t["claim_work"], "deploy_height": t["deploy_height"],
                "deploy_txid": t["deploy_txid"], "deploy_cost": t["deploy_cost"], "claims": t["claims"], "minted": t["minted"],
                "minted_out": minted_out, "reward": self.tok_reward(t),
                "next_bits": f"{d.target_to_bits(t['targets'][-1]):08x}",
                "pool": {"open": t["pool_open"], "work": t["pool_work"], "token": t["pool_token"], "lp": t["lp_total"],
                         "locked_lp": t["locked_lp"]}}

    def multi_summary(self) -> dict:
        return {"tokens": [self.token_view(t) for t in sorted(self.tokens)],
                "token_balances": {str(t): dict(sorted(b.items())) for t, b in sorted(self.tok_bal.items()) if b},
                "lp_balances": {str(t): dict(sorted(b.items())) for t, b in sorted(self.lp_bal.items()) if b}}

    def _bal(self, tid: int) -> dict[str, int]:
        return self.balances if tid == 0 else self.tok_bal.setdefault(tid, {})

    def _check_token_claim(self, s, tid, outputs, height):
        """None when the proof is valid, else the reason (same checks as a WORK claim, SPEC section 4)."""
        from indexer import payout_of, TIME_WINDOW
        pay = payout_of(outputs[s["out"]])
        if pay is None:
            return "payout output is not P2PKH or P2SH"
        tok = self.tokens[tid]
        if not (max(self.launch, tok["deploy_height"]) <= s["anchor"] < height and height - s["anchor"] <= self.p["anchor_window"]):
            return "anchor outside the window"
        if not d.version_ok(s["version"]):
            return "version"
        anchor_hash, anchor_time = self.anchor_lookup(s["anchor"])
        if not anchor_time <= s["time"] <= anchor_time + TIME_WINDOW:
            return "time outside the window"
        target = self.tok_target_for_anchor(tok, s["anchor"])
        if target is None or self.tok_target_for_anchor(tok, height) is None:
            return "anchor outside the window"
        root = d.token_merkle_root(tid, self.net, pay[0], pay[1], s["en1"], s["en2"])
        hdr = d.header(s["version"], bytes.fromhex(anchor_hash)[::-1], root, s["time"], d.target_to_bits(target), s["nonce"])
        if d.work_hash(hdr) > self.tok_claim_target(tok, s["anchor"], height):
            return "work above target"
        s["work_hash"] = d.sha256d(hdr)[::-1].hex()
        if s["work_hash"] in tok["seen"]:
            return "solution already claimed"
        return None

    # ---------- one transaction ----------

    def apply_tx_multi(self, txid, inputs, outputs, height, block_claims, msg_at, body):
        from indexer import Malformed, parse_multi, is_op_return, U64
        n_out = len(outputs)
        first_plain = next((i for i, s in enumerate(outputs) if not is_op_return(s)), None)
        held_w = sum(self.balances.get(op, 0) for op in inputs)
        held = {0: held_w}
        for tid, b in self.tok_bal.items():
            v = sum(b.get(op, 0) for op in inputs)
            if v:
                held[tid] = v
        held_lp = {}
        for tid, b in self.lp_bal.items():
            v = sum(b.get(op, 0) for op in inputs)
            if v:
                held_lp[tid] = v
        ev = {"height": height, "txid": txid}
        ops = None
        if body is not None:
            try:
                ops = parse_multi(body)
                for o in out_refs(ops):
                    if o >= n_out:
                        raise Malformed("output index does not exist")
                for s in ops:
                    if s[0] in ("deploy", "tclaim", "tedict", "swap", "add", "remove"):
                        pass
            except Malformed as e:
                ev["malformed"] = str(e)
                ops = None
        for op in inputs:
            self.balances.pop(op, None)
            for b in self.tok_bal.values():
                b.pop(op, None)
            for b in self.lp_bal.values():
                b.pop(op, None)

        credit = {}      # tid -> [amount per output]
        credit_lp = {}
        burn = {}
        burn_lp = {}

        def give(tid, o, amt):
            if not amt:
                return
            if is_op_return(outputs[o]):
                if tid == 0:
                    self.burned += amt
                burn[tid] = burn.get(tid, 0) + amt
            else:
                c = credit.setdefault(tid, [0] * n_out)
                c[o] += amt

        def give_lp(tid, o, amt):
            if not amt:
                return
            if is_op_return(outputs[o]):
                burn_lp[tid] = burn_lp.get(tid, 0) + amt
            else:
                c = credit_lp.setdefault(tid, [0] * n_out)
                c[o] += amt

        unalloc = dict(held)
        unalloc_lp = dict(held_lp)
        pointer = None
        touched_tokens = set()
        pool_changed = set()

        def avail(tid):
            return unalloc.get(tid, 0)

        def maybe_open(tid, ev_list):
            t = self.tokens[tid]
            if t["claims"] >= t["max_claims"] and not t["pool_open"] and t["pool_work"] > 0:
                floor = max(1, t["minted"] // 10)
                t["pool_token"] += floor
                t["locked_lp"] = math.isqrt(t["pool_work"] * t["pool_token"])
                t["lp_total"] += t["locked_lp"]
                t["pool_open"] = True
                ev_list.append({"token": tid, "floor": floor, "pool_work": t["pool_work"], "pool_token": t["pool_token"], "locked_lp": t["locked_lp"]})

        if body is not None and ops is None:
            # malformed: every asset goes to the first plain output (SPEC section 6)
            pass
        elif ops is not None:
            results = {"deploys": [], "token_claims": [], "swaps": [], "pool_adds": [], "pool_removes": []}
            opened = []
            for s in ops:
                kind = s[0]
                if kind == "claim":
                    c = s[1]
                    why = self.check_claim(c, outputs, height)
                    if why is None and block_claims[0] >= self.p["max_per_block"]:
                        why = "block already has the maximum number of claims"
                    if why is None:
                        amount = self.reward(self.claims)
                        self.claims += 1
                        self.epoch_claims += 1
                        block_claims[0] += 1
                        self.seen.add(c["work_hash"])
                        self.minted += amount
                        give(0, c["out"], amount)
                        ev["claim"] = {"valid": True, "amount": amount, "out": c["out"], "work_hash": c["work_hash"]}
                    else:
                        ev["claim"] = {"valid": False, "reason": why}
                elif kind == "edict":
                    tid, o, amount = s[1], s[2], s[3]
                    if tid != 0 and tid not in self.tokens:
                        results.setdefault("ignored_edicts", []).append({"token": tid, "reason": "no such token"})
                        continue
                    free = avail(tid)
                    moved = free if amount == 0 else min(amount, free)
                    give(tid, o, moved)
                    unalloc[tid] = free - moved
                    if tid:
                        touched_tokens.add(tid)
                elif kind == "pointer":
                    pointer = s[1]
                elif kind == "deploy":
                    r = self._deploy(s[1], txid, height, unalloc)
                    results["deploys"].append(r)
                elif kind == "tclaim":
                    tid = s[1]
                    r = self._token_claim(s, outputs, height, unalloc, give, opened)
                    results["token_claims"].append(r)
                    touched_tokens.add(tid)
                elif kind == "swap":
                    r = self._swap(s, unalloc, give)
                    results["swaps"].append(r)
                    touched_tokens.add(s[1]); pool_changed.add(s[1])
                elif kind == "add":
                    r = self._pool_add(s, unalloc, give_lp)
                    results["pool_adds"].append(r)
                    touched_tokens.add(s[1]); pool_changed.add(s[1])
                elif kind == "remove":
                    r = self._pool_remove(s, unalloc_lp, give)
                    results["pool_removes"].append(r)
                    touched_tokens.add(s[1]); pool_changed.add(s[1])
            for k, v in results.items():
                if v:
                    ev[k] = v
            if opened:
                ev["pool_opened"] = opened
        # remainders: POINTER for every token and LP, else the first plain output, else burned
        dest = pointer if pointer is not None else first_plain
        for tid, free in unalloc.items():
            if free:
                if dest is None:
                    if tid == 0:
                        self.burned += free
                    burn[tid] = burn.get(tid, 0) + free
                else:
                    give(tid, dest, free)
        for tid, free in unalloc_lp.items():
            if free:
                if dest is None:
                    burn_lp[tid] = burn_lp.get(tid, 0) + free
                else:
                    give_lp(tid, dest, free)
        for tid, c in credit.items():
            b = self._bal(tid)
            for i, a in enumerate(c):
                if a:
                    b[f"{txid}:{i}"] = b.get(f"{txid}:{i}", 0) + a
        for tid, c in credit_lp.items():
            b = self.lp_bal.setdefault(tid, {})
            for i, a in enumerate(c):
                if a:
                    b[f"{txid}:{i}"] = b.get(f"{txid}:{i}", 0) + a
        work_credit = credit.get(0, [0] * n_out)
        involved = body is not None or held_w or any(work_credit) or burn.get(0)
        extra = bool(held_lp or credit_lp or burn_lp or any(t for t in held if t) or any(t for t in credit if t) or any(t for t in burn if t) or touched_tokens or (ops and any(s[0] == "deploy" for s in ops)))
        if involved or extra:
            ev["in"] = held_w
            ev["out"] = {str(i): a for i, a in enumerate(work_credit) if a}
            if burn.get(0):
                ev["burned"] = burn[0]
            if extra:
                tin = {str(t): v for t, v in sorted(held.items()) if t and v}
                tout = {}
                for t, c in sorted(credit.items()):
                    if t:
                        m = {str(i): a for i, a in enumerate(c) if a}
                        if m:
                            tout[str(t)] = m
                tb = {str(t): v for t, v in sorted(burn.items()) if t and v}
                if tin: ev["tokens_in"] = tin
                if tout: ev["tokens_out"] = tout
                if tb: ev["tokens_burned"] = tb
                if held_lp: ev["lp_in"] = {str(t): v for t, v in sorted(held_lp.items())}
                lo = {}
                for t, c in sorted(credit_lp.items()):
                    m = {str(i): a for i, a in enumerate(c) if a}
                    if m: lo[str(t)] = m
                if lo: ev["lp_out"] = lo
                if burn_lp: ev["lp_burned"] = {str(t): v for t, v in sorted(burn_lp.items())}
            self.events.append(ev)

    # ---------- sections ----------

    def _deploy(self, f, txid, height, unalloc):
        r = {"ticker": f["ticker"].decode("ascii", "replace")}
        tick = f["ticker"]
        why = None
        if not 1 <= len(tick) <= 12 or any(not (65 <= ch <= 90 or 48 <= ch <= 57) for ch in tick):
            why = "ticker must be 1 to 12 characters of A-Z or 0-9"
        elif tick == b"WORK":
            why = "WORK is reserved"
        elif tick.decode() in self.by_ticker:
            why = "ticker already deployed"
        elif not 0 <= f["divisibility"] <= 8:
            why = "divisibility above 8"
        elif f["per_claim"] == 0 or f["max_claims"] == 0:
            why = "per_claim and max_claims must be above 0"
        elif (ms := f["per_claim"] * f["max_claims"]) + max(1, ms // 10) > U64M:
            why = "max supply above 2^64-1"
        elif f["start_difficulty"] < 1:
            why = "start_difficulty below 1"
        elif self.tok_start_target(max(f["start_difficulty"], 1)) == 0:
            why = "start_difficulty too high"
        cost = deploy_cost(len(tick), self.p["reward"])
        if why is None and unalloc.get(0, 0) < cost:
            why = "not enough WORK"
        if why is not None:
            r.update(valid=False, reason=why)
            return r
        tid = len(self.tokens) + 1
        e_now = self.epoch_of(height)
        st = self.tok_start_target(f["start_difficulty"])
        self.tokens[tid] = dict(ticker=tick.decode(), divisibility=f["divisibility"], per_claim=f["per_claim"], max_claims=f["max_claims"],
                                start_difficulty=f["start_difficulty"], halving_claims=f["halving_claims"], claim_work=f["claim_work"],
                                deploy_height=height, deploy_txid=txid, deploy_cost=cost, claims=0, minted=0,
                                targets=[st] * (e_now + 1), epoch_claims=0, seen=set(),
                                pool_work=cost, pool_token=0, lp_total=0, locked_lp=0, pool_open=False)
        self.by_ticker[tick.decode()] = tid
        unalloc[0] = unalloc.get(0, 0) - cost
        r.update(valid=True, token=tid, cost=cost)
        return r

    def _token_claim(self, s, outputs, height, unalloc, give, opened):
        _, tid, c = s
        r = {"token": tid, "out": c["out"]}
        if tid == 0 or tid not in self.tokens:
            r.update(valid=False, reason="no such token")
            return r
        tok = self.tokens[tid]
        why = self._check_token_claim(c, tid, outputs, height)
        if why is None and tok["claims"] >= tok["max_claims"]:
            why = "token minted out"
        if why is None and self.block_claims_by_token.get(tid, 0) >= self.p["max_per_block"]:
            why = "block already has the maximum number of claims for this token"
        if why is None and tok["claim_work"] > unalloc.get(0, 0):
            why = "not enough WORK for the claim fee"
        if why is not None:
            r.update(valid=False, reason=why)
            return r
        amount = self.tok_reward(tok)
        tok["claims"] += 1
        tok["epoch_claims"] += 1
        self.block_claims_by_token[tid] = self.block_claims_by_token.get(tid, 0) + 1
        tok["seen"].add(c["work_hash"])
        tok["minted"] += amount
        give(tid, c["out"], amount)
        if tok["claim_work"]:
            unalloc[0] -= tok["claim_work"]
            tok["pool_work"] += tok["claim_work"]
        r.update(valid=True, amount=amount, work_hash=c["work_hash"])
        if tok["claim_work"]:
            r["claim_work"] = tok["claim_work"]
        maybe = []
        self._maybe_open(tid, maybe)
        opened.extend(maybe)
        return r

    def _maybe_open(self, tid, ev_list):
        t = self.tokens[tid]
        if t["claims"] >= t["max_claims"] and not t["pool_open"] and t["pool_work"] > 0:
            floor = max(1, t["minted"] // 10)
            t["pool_token"] += floor
            locked = math.isqrt(t["pool_work"] * t["pool_token"])
            if locked == 0:
                t["pool_token"] -= floor   # too small for one LP share: the pool stays closed
                return
            t["locked_lp"] = locked
            t["lp_total"] += locked
            t["pool_open"] = True
            ev_list.append({"token": tid, "floor": floor, "pool_work": t["pool_work"], "pool_token": t["pool_token"], "locked_lp": t["locked_lp"]})

    def _swap(self, s, unalloc, give):
        _, tid, direction, amount_in, min_out, out = s
        r = {"token": tid, "direction": direction, "amount_in": amount_in}
        if tid == 0 or tid not in self.tokens:
            r.update(ok=False, reason="no such token"); return r
        t = self.tokens[tid]
        if not t["pool_open"]:
            r.update(ok=False, reason="pool not open"); return r
        src = 0 if direction == 0 else tid
        if unalloc.get(src, 0) < amount_in:
            r.update(ok=False, reason="not enough input"); return r
        rin, rout = (t["pool_work"], t["pool_token"]) if direction == 0 else (t["pool_token"], t["pool_work"])
        eff = amount_in * 99 // 100
        o = eff * rout // (rin + eff) if rin + eff else 0
        if o == 0:
            r.update(ok=False, reason="output rounds to 0"); return r
        if o >= rout:
            r.update(ok=False, reason="output not below the reserve"); return r
        if o < min_out:
            r.update(ok=False, reason="below min_out"); return r
        u64_max = (1 << 64) - 1
        if (direction == 0 and t["pool_work"] + amount_in > u64_max) or (direction == 1 and t["pool_token"] + amount_in > u64_max):
            r.update(ok=False, reason="reserve overflow"); return r
        unalloc[src] -= amount_in
        if direction == 0:
            t["pool_work"] += amount_in; t["pool_token"] -= o
            give(tid, out, o)
        else:
            t["pool_token"] += amount_in; t["pool_work"] -= o
            give(0, out, o)
        r.update(ok=True, amount_out=o, out=out)
        return r

    def _pool_add(self, s, unalloc, give_lp):
        _, tid, work_in, token_in, min_lp, out = s
        r = {"token": tid, "work_in": work_in, "token_in": token_in}
        if tid == 0 or tid not in self.tokens:
            r.update(ok=False, reason="no such token"); return r
        t = self.tokens[tid]
        if unalloc.get(0, 0) < work_in or unalloc.get(tid, 0) < token_in:
            r.update(ok=False, reason="not enough input"); return r
        if not t["pool_open"] and (t["claims"] < t["max_claims"] or (t["lp_total"] == 0 and t["pool_work"] > 0)):
            r.update(ok=False, reason="pool opens at mint-out"); return r
        if not t["pool_open"] and t["lp_total"] > 0 and t["pool_work"] > 0 and t["pool_token"] > 0:
            # closed by a removal that emptied one reserve while LP shares remain: add proportionally, reopening it
            lp = min(work_in * t["lp_total"] // t["pool_work"], token_in * t["lp_total"] // t["pool_token"])
            used_w = -(-lp * t["pool_work"] // t["lp_total"])
            used_t = -(-lp * t["pool_token"] // t["lp_total"])
            opening = False
        elif not t["pool_open"]:
            # reopening after mint-out if every LP share was burned and no locked pool_work remains
            lp = math.isqrt(work_in * token_in)
            used_w, used_t = work_in, token_in
            opening = True
        else:
            if t["pool_work"] == 0 or t["pool_token"] == 0 or t["lp_total"] == 0:
                r.update(ok=False, reason="pool reserves are empty"); return r
            lp = min(work_in * t["lp_total"] // t["pool_work"], token_in * t["lp_total"] // t["pool_token"])
            used_w = -(-lp * t["pool_work"] // t["lp_total"])
            used_t = -(-lp * t["pool_token"] // t["lp_total"])
            opening = False
        if lp == 0:
            r.update(ok=False, reason="LP rounds to 0"); return r
        if lp < min_lp:
            r.update(ok=False, reason="below min_lp"); return r
        if used_w > work_in or used_t > token_in:
            r.update(ok=False, reason="not enough input"); return r
        u64_max = (1 << 64) - 1
        if lp > u64_max or t["lp_total"] + lp > u64_max:
            r.update(ok=False, reason="LP overflow"); return r
        if t["pool_work"] + used_w > u64_max or t["pool_token"] + used_t > u64_max:
            r.update(ok=False, reason="reserve overflow"); return r
        unalloc[0] -= used_w
        unalloc[tid] = unalloc.get(tid, 0) - used_t
        t["pool_work"] += used_w
        t["pool_token"] += used_t
        t["lp_total"] += lp
        t["pool_open"] = True
        give_lp(tid, out, lp)
        r.update(ok=True, lp=lp, used_work=used_w, used_token=used_t, opened=opening, out=out)
        return r

    def _pool_remove(self, s, unalloc_lp, give):
        _, tid, lp_amount, min_work, min_token, out = s
        r = {"token": tid, "lp": lp_amount}
        if tid == 0 or tid not in self.tokens:
            r.update(ok=False, reason="no such token"); return r
        t = self.tokens[tid]
        if not t["pool_open"]:
            r.update(ok=False, reason="pool not open"); return r
        if unalloc_lp.get(tid, 0) < lp_amount:
            r.update(ok=False, reason="not enough LP"); return r
        if t["lp_total"] == 0:
            r.update(ok=False, reason="pool not open"); return r
        if lp_amount == t["lp_total"]:
            # the last LP shares (only possible when no protocol-locked LP exists) take the exact reserves
            w, k = t["pool_work"], t["pool_token"]
        else:
            w = lp_amount * t["pool_work"] // t["lp_total"]
            k = lp_amount * t["pool_token"] // t["lp_total"]
        if w < min_work or k < min_token:
            r.update(ok=False, reason="below minimum"); return r
        if w == 0 and k == 0:
            r.update(ok=False, reason="output rounds to 0"); return r
        unalloc_lp[tid] -= lp_amount
        t["lp_total"] -= lp_amount
        t["pool_work"] -= w
        t["pool_token"] -= k
        if t["lp_total"] == 0 or t["pool_work"] == 0 or t["pool_token"] == 0:
            t["pool_open"] = False   # dust reserves, if any, stay in the closed pool
        give(0, out, w)
        give(tid, out, k)
        r.update(ok=True, work_out=w, token_out=k, out=out)
        return r

    def end_block_tokens(self, h):
        from indexer import rounded
        if (h - self.launch + 1) % self.p["epoch"] == 0:
            for tid in sorted(self.tokens):
                t = self.tokens[tid]
                cur = t["targets"][-1]
                raw = cur * (self.p["epoch"] // self.p["blocks_per_claim"]) // max(t["epoch_claims"], 1)
                raw = max(cur // 4, min(cur * 4, raw))
                t["targets"].append(rounded(min(raw, self.p["max_target"])))
                self.events.append({"height": h, "event": "token_epoch", "token": tid, "claims": t["epoch_claims"],
                                    "next_bits": f"{d.target_to_bits(t['targets'][-1]):08x}"})
                t["epoch_claims"] = 0
        self.block_claims_by_token = {}


U64M = (1 << 64) - 1


def deploy_cost(n: int, reward0: int) -> int:
    """WORK locked by a DEPLOY, in claim rewards: 10 / 5 / 1 / 1/2 / 1/10 of REWARD_0 by ticker length
    (mainnet: 25,000 / 12,500 / 2,500 / 1,250 / 250 WORK)."""
    tenths = {1: 100, 2: 50, 3: 10, 4: 5}.get(n, 1)
    return reward0 * tenths // 10


def out_refs(ops):
    for s in ops:
        k = s[0]
        if k == "claim":
            yield s[1]["out"]
        elif k == "edict":
            yield s[2]
        elif k == "pointer":
            yield s[1]
        elif k == "tclaim":
            yield s[2]["out"]
        elif k in ("swap", "add", "remove"):
            yield s[-1]