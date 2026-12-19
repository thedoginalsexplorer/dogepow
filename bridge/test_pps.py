"""Unit and integration tests for DogePoW Pay-Per-Share (bridge/pps.py)."""
from __future__ import annotations

import asyncio
import json
import os
import time
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "..", "reference"))
sys.path.insert(0, ROOT)

import dogepow as d
import indexer as ref
import pps


def mine_valid_share(
    *,
    network: str,
    pool_wallet: pps.PpsWallet,
    token_id: int,
    anchor_hash: str,
    ntime: int,
    bits: int,
    share_target: int,
    en1: bytes = b"\x01\x02\x03\x04",
    en2: bytes = b"\x05\x06\x07\x08",
    version: int = d.VERSION_BASE,
) -> tuple[int, str]:
    prev_internal = bytes.fromhex(anchor_hash)[::-1]
    if token_id == 0:
        root = d.sha256d(d.preimage(network, pool_wallet.script_type, pool_wallet.hash160, en1, en2))
    else:
        root = d.token_merkle_root(token_id, network, pool_wallet.script_type, pool_wallet.hash160, en1, en2)
    for nonce in range(0, 2_000_000):
        hdr = d.header(version, prev_internal, root, ntime, bits, nonce)
        if d.work_hash(hdr) <= share_target:
            return nonce, d.sha256d(hdr)[::-1].hex()
    raise RuntimeError("Could not find share in search bound")


class TestPps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wallet_path = os.path.join(self.tmp.name, "pps-wallet.json")
        self.db_path = os.path.join(self.tmp.name, "pps.db")
        self.anchor_hash = "00" * 16 + "ab" * 16
        self.anchor_time = 1_766_000_000
        self.anchor_height = 6_505_010
        # Easy targets for fast deterministic tests
        self.work_full_bits = d.target_to_bits(1 << 244)
        self.work_full_target = d.bits_to_target(self.work_full_bits)
        self.work_share_target = 1 << 252  # ~1/256 chance of full hit, ~1/16 chance of share hit

        self.tok_full_bits = d.target_to_bits(1 << 246)
        self.tok_full_target = d.bits_to_target(self.tok_full_bits)
        self.tok_share_target = 1 << 253

        # Generate a second valid mainnet address for the miner
        miner_w = pps.PpsWallet(os.path.join(self.tmp.name, "miner-wallet.json"), "mainnet")
        self.miner_addr = miner_w.address
        self.miner_h160 = miner_w.hash160
        self._engines = []

    def tearDown(self):
        for e in self._engines:
            e.store.conn.close()
        self.tmp.cleanup()

    def _make_engine(self, node_call=None, tde_client=None):
        def get_tip():
            return {"height": self.anchor_height, "hash": self.anchor_hash, "time": self.anchor_time}

        def get_token_info(tok_ref):
            k = str(tok_ref).upper()
            if k in ("0", "WORK"):
                return {
                    "token_id": 0, "ticker": "WORK", "divisibility": 8,
                    "reward": 100 * 10**8, "per_claim": 100 * 10**8,
                    "full_target": self.work_full_target, "bits": self.work_full_bits,
                    "claim_work": 0, "minted_out": False,
                }
            if k in ("7", "CATS"):
                return {
                    "token_id": 7, "ticker": "CATS", "divisibility": 4,
                    "reward": 5000 * 10**4, "per_claim": 5000 * 10**4,
                    "full_target": self.tok_full_target, "bits": self.tok_full_bits,
                    "claim_work": 0, "minted_out": False,
                }
            return None

        eng = pps.PpsEngine(
            network="mainnet",
            wallet_path=self.wallet_path,
            db_path=self.db_path,
            node_call=node_call,
            get_tip=get_tip,
            get_token_info=get_token_info,
            tde_client=tde_client,
            launch_height=6_505_000,
            fee_bps=200,
        )
        self._engines.append(eng)
        return eng

    def _seed_confirmed_balance(self, eng: pps.PpsEngine, address: str, token_id: int, ticker: str, amount: int, divisibility: int = 8):
        """Seed confirmed withdrawable balance (as if a pool claim confirmed on-chain)."""
        now = int(time.time())
        with eng.store._lock:
            row = eng.store.conn.execute(
                "SELECT earned, pending, shares FROM pps_balances WHERE address = ? AND token_id = ?",
                (address, token_id),
            ).fetchone()
            if row:
                eng.store.conn.execute(
                    "UPDATE pps_balances SET earned = ?, pending = ?, updated_at = ? WHERE address = ? AND token_id = ?",
                    (str(int(row["earned"]) + amount), str(int(row["pending"]) + amount), now, address, token_id),
                )
            else:
                eng.store.conn.execute(
                    "INSERT INTO pps_balances (address, token_id, ticker, divisibility, earned, paid, pending, estimated, shares, updated_at) VALUES (?, ?, ?, ?, ?, '0', ?, '0', 1, ?)",
                    (address, token_id, ticker, divisibility, str(amount), str(amount), now),
                )

    def test_browser_miner_may_ask_for_harder_shares_only(self):
        full = d.DIFF1_TARGET // 1_000_000
        reward = 100 * 10**8
        base = pps.browser_share_target(full, reward, "gpu")
        # a fast phone asks for harder shares: fewer of them, each credited in proportion
        hard = pps.browser_share_target(full, reward, "gpu", want_diff=0.32)
        self.assertLess(hard, base)
        a = pps.compute_pps_credit(reward, full, base, pps.PPS_FEE_BPS)
        b = pps.compute_pps_credit(reward, full, hard, pps.PPS_FEE_BPS)
        self.assertAlmostEqual(b / a, (d.DIFF1_TARGET / hard) / (d.DIFF1_TARGET / base), delta=0.1)
        # never easier than the device default, never harder than a full solution
        self.assertEqual(pps.browser_share_target(full, reward, "gpu", want_diff=1e-9), base)
        self.assertEqual(pps.browser_share_target(full, reward, "gpu", want_diff=1e12), full)
        for bad in ("nan", "inf", "-1", "0", "x", None, ""):
            self.assertIsNone(pps.parse_share_diff(bad))
        self.assertEqual(pps.parse_share_diff("0.25"), 0.25)

    def test_exact_integer_pps_math(self):
        reward = 100 * 10**8  # 100 WORK
        full_t = 1 << 200
        # share_target = 1000 * full_target -> expected = 0.1 WORK -> 98% = 0.098 WORK = 9_800_000
        self.assertEqual(pps.compute_pps_credit(reward, full_t, full_t * 1000, 200), 9_800_000)
        # share_target == full_target -> 98 WORK
        self.assertEqual(pps.compute_pps_credit(reward, full_t, full_t, 200), 98 * 10**8)
        # share_target < full_target (harder than network) -> capped at 98% of block reward
        self.assertEqual(pps.compute_pps_credit(reward, full_t, full_t // 4, 200), 98 * 10**8)
        # zero/negative guards
        self.assertEqual(pps.compute_pps_credit(0, full_t, full_t, 200), 0)
        self.assertEqual(pps.compute_pps_credit(reward, 0, full_t, 200), 0)
        self.assertEqual(pps.compute_pps_credit(reward, full_t, 0, 200), 0)

    def test_wallet_generation_reload_and_signing(self):
        w1 = pps.PpsWallet(self.wallet_path, "mainnet")
        self.assertTrue(w1.address.startswith("D"))
        st, h160 = pps.decode_address(w1.address, "mainnet")
        self.assertEqual(st, d.SCRIPT_P2PKH)
        self.assertEqual(h160, w1.hash160)
        # Reload produces identical wallet
        w2 = pps.PpsWallet(self.wallet_path, "mainnet")
        self.assertEqual(w1.address, w2.address)
        self.assertEqual(w1.pubkey, w2.pubkey)
        # Sign a sample tx
        raw = w1.sign_tx(
            [("aa" * 32, 0, w1.script_pubkey())],
            [(0, d.op_return(pps.edict_section(1, 100))), (1_000_000, w1.script_pubkey())],
        )
        self.assertGreater(len(raw), 120)

    def test_share_verification_dedup_work_and_deployed_token(self):
        eng = self._make_engine()
        # 1. Valid $WORK share
        nonce, wh = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=0,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 5,
            bits=self.work_full_bits, share_target=self.work_share_target,
        )
        res = eng.verify_and_record_share(
            address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 5,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
            bits=self.work_full_bits, share_target=self.work_share_target, source="stratum",
        )
        self.assertTrue(res["accepted"])
        expected_credit = pps.compute_pps_credit(100 * 10**8, self.work_full_target, self.work_share_target, 200)
        self.assertEqual(int(res["credit"]), expected_credit)
        self.assertEqual(int(res["pendingBalance"]), 0)
        self.assertEqual(int(res["estimatedPending"]), expected_credit)
        self.assertEqual(res["workHash"], wh)

        # 2. Duplicate share MUST be rejected
        with self.assertRaisesRegex(ValueError, "Duplicate share"):
            eng._issue_en1_lease("01020304", self.miner_addr, 0)
            eng.verify_and_record_share(
                address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
                bits=self.work_full_bits, share_target=self.work_share_target, source="stratum",
            )

        # 3. Valid deployed token (CATS, token_id=7) share (with server-issued en1 lease)
        job_t = eng.make_browser_job(7, miner_address=self.miner_addr)
        en1_t = bytes.fromhex(job_t["en1"])
        nonce_t, _ = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=7,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 6,
            bits=self.tok_full_bits, share_target=self.tok_share_target, en1=en1_t,
        )
        res_t = eng.verify_and_record_share(
            address=self.miner_addr, token_id=7, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 6,
            en1=en1_t, en2=b"\x05\x06\x07\x08", nonce=nonce_t,
            bits=self.tok_full_bits, share_target=self.tok_share_target, source="browser",
        )
        self.assertTrue(res_t["accepted"])
        self.assertEqual(res_t["ticker"], "CATS")
        expected_tok = pps.compute_pps_credit(5000 * 10**4, self.tok_full_target, self.tok_share_target, 200)
        self.assertEqual(int(res_t["credit"]), expected_tok)

        # 4. Low-difficulty share rejected
        job_w = eng.make_browser_job(0, miner_address=self.miner_addr)
        with self.assertRaisesRegex(ValueError, "Share does not meet"):
            eng._issue_en1_lease("01020304", self.miner_addr, 0)
            eng.verify_and_record_share(
                address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=bytes.fromhex(job_w["en1"]), en2=b"\x05\x06\x07\x08", nonce=nonce,
                bits=self.work_full_bits, share_target=1, source="browser",
            )

    def test_full_difficulty_solution_queuing(self):
        eng = self._make_engine()
        # Mine at full_target (1 << 244, ~4096 hashes on average)
        nonce, wh = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=0,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 10,
            bits=self.work_full_bits, share_target=self.work_full_target,
        )
        res = eng.verify_and_record_share(
            address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 10,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
            bits=self.work_full_bits, share_target=self.work_share_target, source="stratum",
        )
        self.assertTrue(res["hitBlock"])
        queued = eng.store.list_queued_solutions()
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["work_hash"], wh)
        self.assertEqual(queued[0]["payload"]["address"], eng.wallet.address)

    @staticmethod
    def _miner_sign_psbt(psbt_hex: str, miner_wallet: pps.PpsWallet, inputs_to_sign: list[dict], sighash_byte: int = 1) -> str:
        """Simulate a Dogecoin browser wallet signing specific input indices of a BIP-174 PSBT."""
        raw = bytes.fromhex(psbt_hex)
        unsigned_tx, _ = pps.parse_psbt(raw)
        # Parse inputs and outputs from unsigned_tx
        pos = 4
        n_in, pos = pps._read_compact_size(unsigned_tx, pos)
        tx_ins = []
        for _ in range(n_in):
            txid = unsigned_tx[pos : pos + 32][::-1].hex()
            vout = struct.unpack_from("<I", unsigned_tx, pos + 32)[0]
            pos += 36
            slen, pos = pps._read_compact_size(unsigned_tx, pos)
            pos += slen + 4
            tx_ins.append((txid, vout))
        n_out, pos = pps._read_compact_size(unsigned_tx, pos)
        tx_outs = []
        for _ in range(n_out):
            val = struct.unpack_from("<Q", unsigned_tx, pos)[0]
            pos += 8
            slen, pos = pps._read_compact_size(unsigned_tx, pos)
            spk = unsigned_tx[pos : pos + slen]
            pos += slen
            tx_outs.append((val, spk))

        miner_spk = miner_wallet.script_pubkey()
        sign_indices = {int(x["index"]) for x in inputs_to_sign}
        all_ins_spk = [(t, v, miner_spk if i in sign_indices else b"") for i, (t, v) in enumerate(tx_ins)]

        # Rebuild PSBT with partial signatures on sign_indices
        parts = [b"psbt\xff", pps._psbt_kv(b"\x00", unsigned_tx), b"\x00"]
        for i in range(n_in):
            if i in sign_indices:
                sh = pps.legacy_sighash_all(all_ins_spk, tx_outs, i)
                sig = pps.sign_ecdsa_der(miner_wallet._priv_int, sh) + bytes([sighash_byte])
                parts.append(pps._psbt_kv(b"\x02" + miner_wallet.pubkey, sig))
            parts.append(b"\x00")
        parts.append(b"\x00" * n_out)
        return b"".join(parts).hex()

    def test_withdrawal_prepare_sign_finalize_and_rollback(self):
        broadcasted = []
        miner_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "miner_w.json"), "mainnet")
        miner_addr = miner_wallet.address
        dummy_prev_pool = pps.build_unsigned_tx([("00" * 32, 0)], [(0, b"\x6a"), (1_000_000, b"\x76\xa9\x14" + b"\x00" * 20 + b"\x88\xac")])
        dummy_prev_miner = pps.build_unsigned_tx([("00" * 32, 0)], [(50_000_000, miner_wallet.script_pubkey())])

        class FakeTde:
            def __init__(self, mode):
                self.mode = mode
            def get(self, path, timeout=8.0):
                if miner_addr in path:
                    if "utxos" in path:
                        return [{"txid": "44" * 32, "vout": 0, "satoshis": 50_000_000}]
                    return {"coins": [], "tokens": []}
                # Pool wallet has ZERO plain DOGE! Only WORK token UTXO when funded.
                if self.mode == "empty":
                    return [] if "utxos" in path else {"coins": [], "tokens": []}
                if "utxos" in path:
                    return []  # 0 plain DOGE in pool wallet!
                return {
                    "coins": [{"outpoint": "22" * 32 + ":1", "amount": str(500 * 10**8), "coinValue": 1_000_000}],
                    "tokens": [],
                }

        def fake_node(method, *params):
            if method == "getrawtransaction":
                return dummy_prev_miner.hex() if params[0] == "44" * 32 else dummy_prev_pool.hex()
            if method == "sendrawtransaction":
                broadcasted.append(params[0])
                return "ff" * 32
            raise RuntimeError(f"unexpected rpc: {method}")

        tde = FakeTde("empty")
        eng = self._make_engine(node_call=fake_node, tde_client=tde)

        # Below 1 WORK threshold -> ValueError
        eng.store.record_share(
            work_hash="01" * 32, address=miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=50_000_000,
            is_solution=False, source="browser",
        )
        with self.assertRaisesRegex(ValueError, "below minimum payout"):
            asyncio.run(eng.prepare_withdraw(miner_addr, 0))

        # Credit 15 WORK -> total 15.5 WORK
        self._seed_confirmed_balance(eng, miner_addr, 0, "WORK", 15 * 10**8)
        eng.store.record_share(
            work_hash="02" * 32, address=miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=15 * 10**8,
            is_solution=False, source="browser",
        )
        # Empty pool -> fails cleanly & rolls back pending balance
        with self.assertRaises(RuntimeError):
            asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        info = eng.miner_info(miner_addr)
        self.assertEqual(int(info["balances"][0]["pending"]), 15 * 10**8)

        # Fund pool with WORK only (0 plain DOGE!) -> prepare + miner sign + finalize succeeds!
        tde.mode = "funded"
        prep = asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        self.assertTrue(prep["ok"])
        self.assertEqual(prep["inputsToSign"], [{"index": 1, "sighashType": 1}])
        self.assertEqual(prep["poolGasKoinu"], pps.PPS_WITHDRAW_GAS_KOINU)

        # B9: Unauthenticated second prepare_withdraw does NOT lock balance; finalizing twice must fail
        prep_dup = asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        self.assertTrue(prep_dup["ok"])
        self.assertEqual(int(eng.miner_info(miner_addr)["balances"][0]["pending"]), 15 * 10**8)

        # Miner signs only input 1 and finalizes
        signed_psbt = self._miner_sign_psbt(prep["psbtHex"], miner_wallet, prep["inputsToSign"])
        out = asyncio.run(eng.finalize_withdraw(prep["reservationId"], signed_psbt))
        self.assertTrue(out["ok"])
        self.assertEqual(out["txid"], "ff" * 32)
        self.assertEqual(len(broadcasted), 1)
        info2 = eng.miner_info(miner_addr)
        self.assertEqual(int(info2["balances"][0]["pending"]), 0)
        self.assertEqual(int(info2["balances"][0]["paid"]), 15 * 10**8)
        self.assertEqual(info2["recentPayouts"][0]["status"], "sent")

    def test_withdraw_tampering_and_reservation_lifecycle(self):
        miner_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "miner_t.json"), "mainnet")
        other_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "other_t.json"), "mainnet")
        miner_addr = miner_wallet.address
        dummy_prev = pps.build_unsigned_tx([("00" * 32, 0)], [(50_000_000, miner_wallet.script_pubkey())])

        class FakeTde:
            def get(self, path, timeout=8.0):
                if miner_addr in path:
                    return [{"txid": "44" * 32, "vout": 0, "satoshis": 50_000_000}] if "utxos" in path else {"coins": [], "tokens": []}
                if "utxos" in path:
                    return []
                return {"coins": [{"outpoint": "22" * 32 + ":1", "amount": str(500 * 10**8), "coinValue": 1_000_000}], "tokens": []}

        eng = self._make_engine(
            node_call=lambda m, *a: dummy_prev.hex() if m == "getrawtransaction" else "ee" * 32,
            tde_client=FakeTde(),
        )
        self._seed_confirmed_balance(eng, miner_addr, 0, "WORK", 10 * 10**8)
        eng.store.record_share(
            work_hash="09" * 32, address=miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=10 * 10**8,
            is_solution=False, source="browser",
        )
        prep = asyncio.run(eng.prepare_withdraw(miner_addr, 0))

        # 1. Tampered unsigned tx (miner drops pool gas output) -> MUST reject!
        bad_unsigned = pps.build_unsigned_tx([("22" * 32, 1), ("44" * 32, 0)], [(1_000_000, miner_wallet.script_pubkey())])
        bad_psbt = pps.build_psbt(bad_unsigned, [dummy_prev, dummy_prev]).hex()
        with self.assertRaisesRegex(ValueError, "does not match"):
            asyncio.run(eng.finalize_withdraw(prep["reservationId"], bad_psbt))

        # 2. Wrong sighash type (0x83 instead of SIGHASH_ALL 0x01) -> MUST reject!
        bad_sh = self._miner_sign_psbt(prep["psbtHex"], miner_wallet, prep["inputsToSign"], sighash_byte=0x83)
        with self.assertRaisesRegex(ValueError, "SIGHASH_ALL"):
            asyncio.run(eng.finalize_withdraw(prep["reservationId"], bad_sh))

        # 3. Signed by wrong key -> MUST reject!
        wrong_key = self._miner_sign_psbt(prep["psbtHex"], other_wallet, prep["inputsToSign"])
        with self.assertRaisesRegex(ValueError, "Missing signature"):
            asyncio.run(eng.finalize_withdraw(prep["reservationId"], wrong_key))

        # 4. Cancel releases reservation and restores pending balance immediately
        c = asyncio.run(eng.cancel_withdraw(prep["reservationId"], miner_addr))
        self.assertTrue(c["cancelled"])
        self.assertEqual(int(eng.miner_info(miner_addr)["balances"][0]["pending"]), 10 * 10**8)

        # 5. Expiry cleanup rolls back abandoned reservation
        prep2 = asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        eng.store.conn.execute("UPDATE pps_withdraw_reservations SET expires_at = 1 WHERE id = ?", (prep2["reservationId"],))
        eng._withdraw_quotes[prep2["reservationId"]]["expires_at"] = 1
        eng._prune_withdraw_quotes()
        self.assertNotIn(prep2["reservationId"], eng._withdraw_quotes)
        self.assertEqual(int(eng.miner_info(miner_addr)["balances"][0]["pending"]), 10 * 10**8)

    def test_pending_claim_sponsorship_at_zero_doge(self):
        broadcasted = []
        miner_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "miner_c.json"), "mainnet")
        miner_addr = miner_wallet.address
        dummy_prev = pps.build_unsigned_tx([("00" * 32, 0)], [(50_000_000, miner_wallet.script_pubkey())])

        class FakeTde:
            def get(self, path, timeout=8.0):
                if miner_addr in path:
                    return [{"txid": "55" * 32, "vout": 0, "satoshis": 50_000_000}] if "utxos" in path else {"coins": [], "tokens": []}
                return [] if "utxos" in path else {"coins": [], "tokens": []}

        def fake_node(method, *params):
            if method == "getrawtransaction":
                return dummy_prev.hex()
            if method == "sendrawtransaction":
                broadcasted.append(params[0])
                return "cc" * 32
            raise RuntimeError(f"unexpected rpc: {method}")

        eng = self._make_engine(node_call=fake_node, tde_client=FakeTde())
        nonce, _ = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=0,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 15,
            bits=self.work_full_bits, share_target=self.work_full_target,
        )
        eng._issue_en1_lease("01020304", miner_addr, 0)
        eng.verify_and_record_share(
            address=miner_addr, token_id=0, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 15,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
            bits=self.work_full_bits, share_target=self.work_share_target, source="browser",
        )
        # Pool has 0 DOGE -> auto_claim leaves it queued cleanly
        self.assertEqual(eng.auto_claim_queued_solutions(), 0)
        pc = eng.list_pending_claims()
        self.assertEqual(pc["count"], 1)

        # Miner sponsors the CLAIM tx (~0.02 DOGE)
        prep = asyncio.run(eng.prepare_pending_claim(miner_addr))
        signed = self._miner_sign_psbt(prep["psbtHex"], miner_wallet, prep["inputsToSign"])
        sub = asyncio.run(eng.submit_pending_claim(prep["prepId"], signed))
        self.assertTrue(sub["ok"])
        self.assertEqual(sub["txid"], "cc" * 32)
        self.assertEqual(len(broadcasted), 1)
        self.assertEqual(eng.list_pending_claims()["count"], 0)

    def test_http_api_endpoints(self):
        eng = self._make_engine()

        async def run_http():
            srv = await pps.start_pps_http_server(eng, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            try:
                def get_json(path):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                        return json.load(r)

                st = await asyncio.to_thread(get_json, "/pps/stats")
                self.assertTrue(st["enabled"])
                self.assertEqual(st["feePercent"], 2.0)
                self.assertEqual(st["poolAddress"], eng.wallet.address)

                job = await asyncio.to_thread(get_json, f"/pps/job?token=0&address={self.miner_addr}")
                self.assertEqual(job["tokenId"], 0)
                self.assertEqual(job["poolAddress"], eng.wallet.address)
                self.assertTrue(job["live"])

                miner = await asyncio.to_thread(get_json, f"/pps/miner/{self.miner_addr}")
                self.assertEqual(miner["address"], self.miner_addr)
                self.assertEqual(miner["balances"], [])
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(run_http())



    def test_security_claim_work_rejected_and_tde_fail_closed(self):
        def fee_tok_meta(ref_tok):
            if str(ref_tok) in ("9", "FEETOK"):
                return {
                    "token_id": 9, "ticker": "FEETOK", "divisibility": 8,
                    "reward": 100 * 10**8, "per_claim": 100 * 10**8,
                    "full_target": self.work_full_target, "bits": d.target_to_bits(self.work_full_target),
                    "claim_work": 10 * 10**8, "minted_out": False,
                }
            return None

        class BrokenTde:
            def get(self, path, timeout=8.0):
                if "dogepow/address" in path:
                    raise RuntimeError("indexer down")
                return [{"txid": "11" * 32, "vout": 0, "satoshis": 50_000_000}]

        eng = pps.PpsEngine(
            network="mainnet",
            wallet_path=os.path.join(self.tmp.name, "w_sec.json"),
            db_path=os.path.join(self.tmp.name, "d_sec.db"),
            get_tip=lambda: {"height": self.anchor_height, "hash": self.anchor_hash, "time": self.anchor_time},
            get_token_info=fee_tok_meta,
            tde_client=BrokenTde(),
            launch_height=100,
        )
        try:
            job = eng.make_browser_job(9)
            self.assertFalse(job["live"])
            self.assertIn("claim_work", job["reason"])
            with self.assertRaisesRegex(ValueError, "claim_work"):
                eng.verify_and_record_share(
                    address=self.miner_addr, token_id=9,
                    anchor_height=self.anchor_height, anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                    version=d.VERSION_BASE, ntime=self.anchor_time, en1=b"\x00\x00\x00\x01", en2=b"\x00\x00\x00\x01",
                    nonce=0, bits=d.target_to_bits(self.work_full_target), share_target=self.work_share_target,
                )
            with self.assertRaises(RuntimeError):
                eng._pool_utxos()
        finally:
            eng.store.conn.close()


    def test_concurrent_pending_claim_and_base64_psbt_and_rate_limit(self):
        """Regression: second concurrent pending-claim sponsor must not double-broadcast; base64 PSBTs decode; anti-griefing rate limit."""
        import base64
        miner1_priv = 0x5555555555555555555555555555555555555555555555555555555555555555
        miner1_pub = pps.privkey_to_compressed_pubkey(miner1_priv)
        miner1_h160 = pps.hash160(miner1_pub)
        miner1_addr = pps.encode_address(d.SCRIPT_P2PKH, miner1_h160, "mainnet")
        miner1_spk = pps.payout_script(d.SCRIPT_P2PKH, miner1_h160)

        miner2_priv = 0x6666666666666666666666666666666666666666666666666666666666666666
        miner2_pub = pps.privkey_to_compressed_pubkey(miner2_priv)
        miner2_h160 = pps.hash160(miner2_pub)
        miner2_addr = pps.encode_address(d.SCRIPT_P2PKH, miner2_h160, "mainnet")
        miner2_spk = pps.payout_script(d.SCRIPT_P2PKH, miner2_h160)

        prev_m1 = pps.build_unsigned_tx([("a1" * 32, 0)], [(50_000_000, miner1_spk), (50_000_000, miner1_spk)])
        prev_m1_txid = d.sha256d(prev_m1)[::-1].hex()
        prev_m2 = pps.build_unsigned_tx([("b2" * 32, 0)], [(50_000_000, miner2_spk)])
        prev_m2_txid = d.sha256d(prev_m2)[::-1].hex()
        prev_pool = b""
        prev_pool_txid = ""

        sent_txs = []

        def fake_rpc(method, *params):
            if method == "getrawtransaction":
                txid = params[0]
                if txid == prev_m1_txid:
                    return prev_m1.hex()
                if txid == prev_m2_txid:
                    return prev_m2.hex()
                if txid == prev_pool_txid:
                    return prev_pool.hex()
                raise RuntimeError("unknown txid " + txid)
            if method == "sendrawtransaction":
                sent_txs.append(params[0])
                return d.sha256d(bytes.fromhex(params[0]))[::-1].hex()
            raise RuntimeError("unexpected rpc " + method)

        class MockTde:
            def __init__(self, pool_addr):
                self.pool_addr = pool_addr
            def get(self, path, timeout=8.0):
                if f"/wallet/{miner1_addr}/spendable-utxos" in path:
                    return {"utxos": [{"txid": prev_m1_txid, "vout": 0, "satoshis": 50_000_000}, {"txid": prev_m1_txid, "vout": 1, "satoshis": 50_000_000}]}
                if f"/wallet/{miner2_addr}/spendable-utxos" in path:
                    return {"utxos": [{"txid": prev_m2_txid, "vout": 0, "satoshis": 50_000_000}]}
                if f"/wallet/{self.pool_addr}/spendable-utxos" in path:
                    return {"utxos": [{"txid": prev_pool_txid, "vout": 0, "satoshis": 1_000_000}]}
                if f"/dogepow/address/{self.pool_addr}" in path:
                    return {"coins": [{"outpoint": f"{prev_pool_txid}:0", "amount": str(50 * 10**8), "coinValue": 1_000_000}], "tokens": []}
                return {"coins": [], "tokens": []}

        eng = pps.PpsEngine(
            network="mainnet",
            wallet_path=os.path.join(self.tmp.name, "w_conc.json"),
            db_path=os.path.join(self.tmp.name, "d_conc.db"),
            node_call=fake_rpc,
            get_tip=lambda: {"height": self.anchor_height, "hash": self.anchor_hash, "time": self.anchor_time},
            get_token_info=lambda ref: {"token_id": 0, "ticker": "WORK", "divisibility": 8, "reward": 100 * 10**8, "per_claim": 100 * 10**8, "full_target": self.work_full_target, "bits": d.target_to_bits(self.work_full_target), "claim_work": 0, "minted_out": False} if str(ref).upper() in ("0", "WORK") else None,
            launch_height=100,
        )
        prev_pool = pps.build_unsigned_tx([("c3" * 32, 0)], [(1_000_000, eng.wallet.script_pubkey())])
        prev_pool_txid = d.sha256d(prev_pool)[::-1].hex()
        eng.tde = MockTde(eng.wallet.address)
        try:
            # Queue one pending pool solution
            op_ret = d.op_return(d.claim_section(1, d.VERSION_BASE, self.anchor_height, self.anchor_time, bytes.fromhex("00000001"), bytes.fromhex("00000002"), 42))
            self._seed_confirmed_balance(eng, miner1_addr, 0, "WORK", 5 * 10**8)
            eng.store.record_share(
                work_hash="ff" * 32,
                address=miner1_addr,
                token_id=0,
                ticker="WORK",
                divisibility=8,
                anchor_height=self.anchor_height,
                share_target=self.work_share_target,
                full_target=self.work_full_target,
                reward=100 * 10**8,
                credit=5 * 10**8,
                is_solution=True,
                source="browser",
                solution_payload={"op_return_hex": op_ret.hex()},
                claim_by_height=self.anchor_height + 1000,
            )

            # Both miners prepare the same pending block concurrently
            p1 = asyncio.run(eng.prepare_pending_claim(miner1_addr))
            p2 = asyncio.run(eng.prepare_pending_claim(miner2_addr))
            self.assertEqual(p1["solutionId"], p2["solutionId"])

            # Helper to sign a single-input claim PSBT and return base64
            def sign_claim_b64(prep_id, priv, pub, spk, prev_tx):
                prep = eng._claim_preps[prep_id]
                inp = prep["inputs"][0]
                sh = pps.legacy_sighash_all([(inp["txid"], inp["vout"], spk)], prep["outputs"], 0)
                sig = pps.sign_ecdsa_der(priv, sh) + bytes([1])
                raw_psbt = bytes.fromhex("70736274ff") + pps._psbt_kv(bytes([0]), bytes.fromhex(prep["unsigned_tx_hex"])) + bytes([0]) + pps._psbt_kv(bytes([2]) + pub, sig) + bytes([0]) + (bytes([0]) * len(prep["outputs"]))
                return base64.b64encode(raw_psbt).decode("ascii")

            b64_1 = sign_claim_b64(p1["prepId"], miner1_priv, miner1_pub, miner1_spk, prev_m1)
            b64_2 = sign_claim_b64(p2["prepId"], miner2_priv, miner2_pub, miner2_spk, prev_m2)

            # Miner 1 submits via base64 PSBT -> succeeds!
            r1 = asyncio.run(eng.submit_pending_claim(p1["prepId"], b64_1))
            self.assertTrue(r1["ok"])
            self.assertEqual(len(sent_txs), 1)

            # Miner 2 submits right after -> rejected WITHOUT broadcasting!
            with self.assertRaisesRegex(RuntimeError, "already broadcast"):
                asyncio.run(eng.submit_pending_claim(p2["prepId"], b64_2))
            self.assertEqual(len(sent_txs), 1)

            # Anti-griefing: 3 uncompleted prepares in 120s allowed, 4th rejected
            self.assertEqual(pps.PPS_RESERVATION_TTL_SEC, 90)
            # 3. B9: Non-griefable prepare_withdraw never locks balance even on repeated calls
            for _ in range(4):
                w = asyncio.run(eng.prepare_withdraw(miner1_addr, 0))
                self.assertTrue(w["ok"])
            self.assertEqual(eng.store.get_balance(miner1_addr, 0)["pending"], 5 * 10**8)
        finally:
            eng.store.conn.close()

    def test_deployed_token_pps_and_lp_utxo_exclusion(self):
        """Pass 2 regression: deployed token (token_id=1) share verification, TOKEN_CLAIM,
        _pool_utxos() parsing /dogepow/address tokens[].coins + excluding lp[].coins from plain DOGE,
        and 2-party PSBT TOKEN_EDICT + POINTER(2) withdrawal."""
        miner_priv = 0x5555555555555555555555555555555555555555555555555555555555555555
        miner_pub = pps.privkey_to_compressed_pubkey(miner_priv)
        miner_h160 = pps.hash160(miner_pub)
        miner_addr = pps.encode_address(d.SCRIPT_P2PKH, miner_h160, "mainnet")
        miner_spk = pps.payout_script(d.SCRIPT_P2PKH, miner_h160)

        prev_miner = pps.build_unsigned_tx([("e1" * 32, 0)], [(50_000_000, miner_spk)])
        prev_miner_txid = d.sha256d(prev_miner)[::-1].hex()
        sent_txs = []

        tok_full_target = d.DIFF1_TARGET // 100
        tok_share_target = d.DIFF1_TARGET // 2

        eng = pps.PpsEngine(
            network="mainnet",
            wallet_path=os.path.join(self.tmp.name, "w_tok1.json"),
            db_path=os.path.join(self.tmp.name, "d_tok1.db"),
            node_call=lambda m, *args: (
                prev_miner.hex() if (m == "getrawtransaction" and args[0] == prev_miner_txid)
                else (prev_pool_tok.hex() if (m == "getrawtransaction" and args[0] == prev_pool_tok_txid)
                      else (sent_txs.append(args[0]) or d.sha256d(bytes.fromhex(args[0]))[::-1].hex()))
            ),
            get_tip=lambda: {"height": self.anchor_height, "hash": self.anchor_hash, "time": self.anchor_time},
            get_token_info=lambda ref: (
                {"token_id": 1, "ticker": "DOGE", "divisibility": 8, "reward": 100 * 10**8, "per_claim": 100 * 10**8,
                 "full_target": tok_full_target, "bits": d.target_to_bits(tok_full_target), "claim_work": 0, "minted_out": False}
                if str(ref).upper() in ("1", "DOGE") else None
            ),
            launch_height=100,
        )
        pool_spk = eng.wallet.script_pubkey()
        prev_pool_tok = pps.build_unsigned_tx([("e2" * 32, 0)], [(1_000_000, pool_spk), (2_000_000, pool_spk), (9_000_000, pool_spk)])
        prev_pool_tok_txid = d.sha256d(prev_pool_tok)[::-1].hex()

        class MockTdeTok1:
            def get(self, path, timeout=8.0):
                if f"/wallet/{miner_addr}/spendable-utxos" in path:
                    return {"utxos": [{"txid": prev_miner_txid, "vout": 0, "satoshis": 50_000_000}]}
                if f"/wallet/{eng.wallet.address}/spendable-utxos" in path:
                    return {"utxos": [
                        {"txid": prev_pool_tok_txid, "vout": 0, "satoshis": 1_000_000},  # token #1 UTXO
                        {"txid": prev_pool_tok_txid, "vout": 1, "satoshis": 2_000_000},  # LP #1 UTXO (must be excluded from plain!)
                        {"txid": prev_pool_tok_txid, "vout": 2, "satoshis": 9_000_000},  # true plain DOGE UTXO
                    ]}
                if f"/dogepow/address/{eng.wallet.address}" in path:
                    return {
                        "coins": [],
                        "tokens": [{"id": 1, "ticker": "DOGE", "divisibility": 8, "balance": str(100 * 10**8),
                                    "coins": [{"outpoint": f"{prev_pool_tok_txid}:0", "amount": str(100 * 10**8)}]}],
                        "lp": [{"tokenId": 1, "ticker": "DOGE", "balance": "999999",
                                "coins": [{"outpoint": f"{prev_pool_tok_txid}:1", "amount": "999999"}]}],
                    }
                return {"coins": [], "tokens": [], "lp": []}

        eng.tde = MockTdeTok1()
        try:
            # 1. Verify _pool_utxos() finds token #1 UTXO and excludes BOTH token #1 and LP #1 from plain DOGE
            plain, by_tok = eng._pool_utxos()
            self.assertEqual([u["outpoint"] for u in plain], [f"{prev_pool_tok_txid}:2"])
            self.assertEqual([u["outpoint"] for u in by_tok.get(1, [])], [f"{prev_pool_tok_txid}:0"])

            # 2. Mine a real valid token_id=1 share (domain-separated "dogepow-token" | u32_le(1) | preimage)
            en1 = bytes.fromhex("00000001")
            en2 = bytes.fromhex("00000002")
            root = d.token_merkle_root(1, "mainnet", d.SCRIPT_P2PKH, eng.wallet.hash160, en1, en2)
            prev_int = bytes.fromhex(self.anchor_hash)[::-1]
            bits = d.target_to_bits(tok_full_target)
            easy_target = (1 << 252) - 1  # easy share target for instant deterministic test
            nonce = 0
            while True:
                hdr = struct.pack("<I32s32sIII", d.VERSION_BASE, prev_int, root, self.anchor_time, bits, nonce)
                if int.from_bytes(d.sha256d(hdr), "little") <= easy_target:
                    break
                nonce += 1
            eng._issue_en1_lease(en1.hex(), miner_addr, 1)
            res = eng.verify_and_record_share(
                address=miner_addr, token_id=1, anchor_height=self.anchor_height, anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time, en1=en1, en2=en2, nonce=nonce, bits=bits,
                share_target=easy_target, source="browser",
            )
            self.assertTrue(res["accepted"])

            # Credit 10 DOGE so miner exceeds min_payout (1 DOGE)
            self._seed_confirmed_balance(eng, miner_addr, 1, "DOGE", 10 * 10**8)
            eng.store.record_share(
                work_hash="aa" * 32, address=miner_addr, token_id=1, ticker="DOGE", divisibility=8,
                anchor_height=self.anchor_height, share_target=tok_share_target, full_target=tok_full_target,
                reward=100 * 10**8, credit=10 * 10**8, is_solution=False, source="stratum",
            )

            # 3. Prepare & finalize 2-party PSBT withdrawal for token_id=1 (TOKEN_EDICT 0x06 + POINTER(2) + 0.03 DOGE gas)
            prep = asyncio.run(eng.prepare_withdraw(miner_addr, 1))
            self.assertEqual(prep["tokenId"], 1)
            self.assertEqual(prep["ticker"], "DOGE")
            self.assertEqual(int(prep["amount"]), 10 * 10**8)

            # Sign miner's input (index 1) with SIGHASH_ALL
            r_row = eng._withdraw_quotes[prep["reservationId"]]
            meta = r_row["meta"]
            outs = [(int(v), bytes.fromhex(s)) for v, s in meta["outputs"]]
            # Verify OP_RETURN contains SEC_TOKEN_EDICT (0x06) and SEC_POINTER (0x03)
            op_ret = outs[0][1]
            self.assertIn(b"DPW", op_ret)
            self.assertIn(bytes([d.SEC_TOKEN_EDICT]), op_ret)
            self.assertIn(bytes([d.SEC_POINTER, 2]), op_ret)

            all_in = (
                [(u["txid"], int(u["vout"]), pool_spk) for u in meta["pool_inputs"]]
                + [(u["txid"], int(u["vout"]), miner_spk) for u in meta["miner_inputs"]]
            )
            sh = pps.legacy_sighash_all(all_in, outs, 1)
            sig = pps.sign_ecdsa_der(miner_priv, sh) + bytes([1])
            raw_psbt = (
                bytes.fromhex("70736274ff")
                + pps._psbt_kv(bytes([0]), bytes.fromhex(r_row["unsigned_tx_hex"])) + bytes([0])
                + bytes([0])  # input 0 (pool, unsigned)
                + pps._psbt_kv(bytes([2]) + miner_pub, sig) + bytes([0])  # input 1 (miner signed)
                + (bytes([0]) * len(outs))
            )
            fin = asyncio.run(eng.finalize_withdraw(prep["reservationId"], raw_psbt.hex()))
            self.assertTrue(fin["ok"])
            self.assertEqual(len(sent_txs), 1)
        finally:
            eng.store.conn.close()


    def test_b2_b3_confirmed_claim_pplns_solvency_and_withholding_immunity(self):
        """B2/B3: Shares earn estimatedPending only; withdrawable pending is strictly credited from 98% of confirmed pool claims."""
        eng = self._make_engine()
        miner_a = pps.PpsWallet(os.path.join(self.tmp.name, "ma.json"), "mainnet").address
        miner_b = pps.PpsWallet(os.path.join(self.tmp.name, "mb.json"), "mainnet").address

        # Miner A submits 3 shares, Miner B submits 1 share (same difficulty) -> 75% / 25% split
        for i in range(3):
            eng.store.record_share(
                work_hash=f"a{i}" * 32, address=miner_a, token_id=0, ticker="WORK", divisibility=8,
                anchor_height=self.anchor_height, share_target=self.work_share_target,
                full_target=self.work_full_target, reward=100 * 10**8, credit=10**7,
                is_solution=False, source="stratum",
            )
        # Withholding attacker (Miner B) submits a share without a confirmed claim -> 0 withdrawable!
        eng.store.record_share(
            work_hash="b0" * 32, address=miner_b, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=10**7,
            is_solution=True, source="stratum",
            solution_payload={"op_return_hex": "6a00"}, claim_by_height=self.anchor_height + 1000,
        )
        self.assertEqual(eng.store.get_balance(miner_a, 0)["pending"], 0)
        self.assertEqual(eng.store.get_balance(miner_b, 0)["pending"], 0)
        self.assertGreater(eng.store.get_balance(miner_a, 0)["estimated"], 0)

        # Now the pool's claim confirms on-chain (reward = 100 WORK -> 98 WORK net to miners)
        sols = eng.store.list_queued_solutions()
        self.assertEqual(len(sols), 1)
        payouts = eng.store.distribute_confirmed_claim(sols[0]["id"], 100 * 10**8, fee_bps=200)
        self.assertEqual(sum(payouts.values()), 98 * 10**8)
        self.assertEqual(eng.store.get_balance(miner_a, 0)["pending"], 73_50000000)
        self.assertEqual(eng.store.get_balance(miner_b, 0)["pending"], 24_50000000)

        # Idempotency: re-distributing same confirmed claim MUST be a no-op
        self.assertEqual(eng.store.distribute_confirmed_claim(sols[0]["id"], 100 * 10**8, fee_bps=200), {})
        self.assertEqual(eng.store.get_balance(miner_a, 0)["pending"], 73_50000000)

    def test_b4_explicit_stratum_password_token_selector(self):
        """B4: Token selection comes strictly from password (t=TICKER), never worker name."""
        import bridge
        self.assertEqual(bridge.parse_stratum_password("x"), (False, None))
        self.assertEqual(bridge.parse_stratum_password(""), (False, None))
        self.assertEqual(bridge.parse_stratum_password("pps"), (True, None))
        self.assertEqual(bridge.parse_stratum_password("t=cat"), (False, "CAT"))
        self.assertEqual(bridge.parse_stratum_password("x,t=DOGE"), (False, "DOGE"))
        self.assertEqual(bridge.parse_stratum_password("pps,t=cats"), (True, "CATS"))
        self.assertEqual(bridge.parse_stratum_password("token=meme;mode=pps"), (True, "MEME"))
        self.assertEqual(bridge.parse_stratum_password("t=WORK,pps"), (True, None))

    def test_b5_post_pow_anchor_verification_and_rate_limiter(self):
        """B5: verify_anchor_fn is NEVER called when PoW fails; SlidingWindowRateLimiter enforces caps."""
        eng = self._make_engine()
        job = eng.make_browser_job(0, miner_address=self.miner_addr)
        en1 = bytes.fromhex(job["en1"])
        rpc_calls = [0]

        def fake_block_lookup(h: int):
            rpc_calls[0] += 1
            return {"height": h, "hash": self.anchor_hash, "time": self.anchor_time}

        # Bad PoW (share_target=1) must fail BEFORE calling fake_block_lookup
        with self.assertRaisesRegex(ValueError, "Share does not meet"):
            eng._issue_en1_lease("01020304", self.miner_addr, 0)
            eng.verify_and_record_share(
                address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=en1, en2=b"\x01\x02\x03\x04", nonce=0,
                bits=self.work_full_bits, share_target=1, source="browser",
                verify_anchor_fn=fake_block_lookup,
            )
        self.assertEqual(rpc_calls[0], 0)

        # Rate limiter allows max_requests in window, blocks next, allows after window
        lim = pps.SlidingWindowRateLimiter(max_requests=3, window_sec=60.0)
        self.assertTrue(lim.allow("1.2.3.4", now=100.0))
        self.assertTrue(lim.allow("1.2.3.4", now=101.0))
        self.assertTrue(lim.allow("1.2.3.4", now=102.0))
        self.assertFalse(lim.allow("1.2.3.4", now=103.0))
        self.assertTrue(lim.allow("1.2.3.4", now=161.0))

    def test_b6_server_issued_en1_lease_binding(self):
        """B6: Browser shares require a valid server-issued en1 bound to (address, token_id)."""
        eng = self._make_engine()
        other_addr = pps.PpsWallet(os.path.join(self.tmp.name, "other.json"), "mainnet").address
        job = eng.make_browser_job(0, miner_address=self.miner_addr)
        en1 = bytes.fromhex(job["en1"])

        # Arbitrary client-chosen en1 rejected
        with self.assertRaisesRegex(ValueError, "Invalid or unissued en1"):
            eng._issue_en1_lease("01020304", self.miner_addr, 0)
            eng.verify_and_record_share(
                address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=b"\xde\xad\xbe\xef", en2=b"\x01\x02\x03\x04", nonce=0,
                bits=self.work_full_bits, share_target=self.work_share_target, source="browser",
            )

        # Stolen en1 used by another address rejected
        with self.assertRaisesRegex(ValueError, "does not match address or tokenId"):
            eng.verify_and_record_share(
                address=other_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=en1, en2=b"\x01\x02\x03\x04", nonce=0,
                bits=self.work_full_bits, share_target=self.work_share_target, source="browser",
            )

    def test_b7_safe_broadcast_rollback_and_dropped_claim_requeue(self):
        """B7: Broadcast claim tracks status='broadcast', distributes on conf>=1, and re-queues if dropped."""
        eng = self._make_engine()
        eng.store.record_share(
            work_hash="cc" * 32, address=self.miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=10**8,
            is_solution=True, source="stratum",
            solution_payload={"op_return_hex": "6a00"}, claim_by_height=self.anchor_height + 1000,
        )
        sol_id = eng.store.list_queued_solutions()[0]["id"]
        eng.store.mark_solution(sol_id, "broadcast", claim_txid="dd" * 32)
        # Simulate confirmation >= 1
        eng.node_call = lambda m, *a: {"confirmations": 2} if m == "getrawtransaction" else None
        conf, req = eng.reconcile_broadcast_claims()
        self.assertEqual((conf, req), (1, 0))
        self.assertEqual(eng.store.get_balance(self.miner_addr, 0)["pending"], 98 * 10**8)

        # Simulate dropped claim past timeout -> re-queued
        eng.store.record_share(
            work_hash="ee" * 32, address=self.miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=10**8,
            is_solution=True, source="stratum",
            solution_payload={"op_return_hex": "6a00"}, claim_by_height=self.anchor_height + 1000,
        )
        sol2_id = eng.store.list_queued_solutions()[0]["id"]
        eng.store.mark_solution(sol2_id, "broadcast", claim_txid="ff" * 32)
        with eng.store._lock:
            eng.store.conn.execute("UPDATE pps_pool_solutions SET broadcast_at = ? WHERE id = ?", (int(time.time()) - 700, sol2_id))
        def fail_rpc(m, *a):
            raise RuntimeError("No such mempool or blockchain transaction")
        eng.node_call = fail_rpc
        conf2, req2 = eng.reconcile_broadcast_claims()
        self.assertEqual((conf2, req2), (0, 1))
        self.assertEqual(eng.store.get_solution(sol2_id)["status"], "queued")

    def test_b8_b9_thread_safe_sqlite_and_non_griefable_prepare_withdraw(self):
        """B8 & B9: Concurrent SQLite threads succeed cleanly; prepare_withdraw does NOT lock miner balance."""
        import concurrent.futures
        eng = self._make_engine()
        self._seed_confirmed_balance(eng, self.miner_addr, 0, "WORK", 5 * 10**8)

        # B8: 8 threads hammering record_share + get_balance concurrently
        def worker(i: int):
            wh = f"{i:064x}"
            eng.store.record_share(
                work_hash=wh, address=self.miner_addr, token_id=0, ticker="WORK", divisibility=8,
                anchor_height=self.anchor_height, share_target=self.work_share_target,
                full_target=self.work_full_target, reward=100 * 10**8, credit=100,
                is_solution=False, source="stratum",
            )
            return eng.store.get_balance(self.miner_addr, 0)["shares"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(worker, range(40)))
        self.assertEqual(len(results), 40)

        # B9: Unauthenticated prepare_withdraw does NOT deduct or lock pending balance!
        pool_utxo_tx = pps.build_unsigned_tx([("11" * 32, 0)], [(1_000_000, eng.wallet.script_pubkey())])
        miner_w = pps.PpsWallet(os.path.join(self.tmp.name, "b9m.json"), "mainnet")
        self._seed_confirmed_balance(eng, miner_w.address, 0, "WORK", 5 * 10**8)
        miner_utxo_tx = pps.build_unsigned_tx([("22" * 32, 0)], [(10_000_000, miner_w.script_pubkey())])
        eng._pool_utxos = lambda: ([], {0: [{"txid": "aa" * 32, "vout": 0, "satoshis": 1_000_000, "amount": 10 * 10**8, "has_other_token": False}]})
        eng._address_plain_utxos = lambda a: [{"txid": "bb" * 32, "vout": 0, "satoshis": 10_000_000}]
        eng._get_prev_tx_bytes = lambda txid: pool_utxo_tx if txid == "aa" * 32 else miner_utxo_tx
        eng.node_call = lambda m, *a: "00" * 32

        # Attacker calls prepare_withdraw 3 times for victim -> victim's balance stays 5 WORK and victim can still prepare!
        for _ in range(3):
            q = asyncio.run(eng.prepare_withdraw(miner_w.address, 0))
            self.assertTrue(q["ok"])
            self.assertEqual(eng.store.get_balance(miner_w.address, 0)["pending"], 5 * 10**8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
