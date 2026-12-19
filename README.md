# DogePoW: multi-token proof of work on Dogecoin

DogePoW is a multi-token proof-of-work protocol on Dogecoin. Its base token, **WORK**, is mined with
SHA-256d proof of work, so a Bitaxe, any Bitcoin ASIC, a GPU, a CPU, or a phone or computer in the
browser can mine it. From the same launch block, anyone can lock WORK to **deploy** another token,
which is then mined with its own SHA-256d proof of work. When a deployed token is mined out, the
protocol opens a **WORK/TOKEN liquidity pool** for it by itself, where anyone can swap or add and
remove liquidity. There is no premine and no team allocation. The rules are in [SPEC.md](SPEC.md)
(draft 0.1): §1–§8 for WORK, §9–§15 for deployed tokens, pools and swaps.

**Mainnet launch: block 6,505,000.** WORK, deployed tokens and the automatic pools all start at that
block. Work must be anchored to that block or a later one; nothing found before it can be claimed.
The web app is [dpaymarket.xyz/dogepow](https://dpaymarket.xyz/dogepow) (also
[doginals.store/dogepow](https://doginals.store/dogepow)).

| Folder | What it is |
| --- | --- |
| `reference/` | Python reference: header and claim encoding (`dogepow.py`), the worked example (`example.py`), the reference indexer (`indexer.py`), and the multi-token, pool and swap rules (`multi.py`) |
| `bridge/` | Stratum v1 bridge (a pool front end) for Bitaxe and other miners (`bridge.py`) with Solo and Pay-Per-Share (`pps.py`) for WORK and deployed tokens, a CPU test miner, and a claim checker |
| `regtest/` | End-to-end test on a private regtest chain (`e2e.py`), the multi-token tests (`multitoken.py`), and the fixture export for the Rust indexer's tests |
| `vectors/` | `multitoken.json`: a synthetic regtest chain and the reference result for deploys, token claims, swaps and pools |
| `pool/` | How the public pool (`pool.dpaymarket.xyz:3334`) is hosted: relay VPS, SSH tunnel, Windows installer |

The Rust indexer is in [thedoginalsexplorer/indexers](https://github.com/thedoginalsexplorer/indexers)
(`crates/indexer/src/dogepow`), checked event for event against `reference/indexer.py`.
[The Doginals Explorer](https://thedoginalsexplorer.com/dogepow) runs it: the `/dogepow` page, the
`/v1/dogepow` API (for example `/v1/dogepow/target/<anchor height>`), a WORK tab on address pages, and
DogePoW outputs left out of spendable UTXOs. The [DPAYMARKET](https://dpaymarket.xyz/dogepow) wallet
shows WORK, deployed tokens and LP shares, and never spends a coin carrying them as plain DOGE.

## How it works, in short

- **The work** is an 80-byte header shaped exactly like a Bitcoin block header. Its previous-block
  field is a recent Dogecoin block (the *anchor*), and its merkle root commits
  to the miner's payout address. Any SHA-256 stratum miner can work on it unchanged.
- **A solution** is a header whose double SHA-256 is at or below the target. It is claimed with an
  OP_RETURN message (`DPW` 0x01) in a Dogecoin transaction whose payout output pays the committed
  address. A valid claim mints 2,500 WORK there; the reward halves every 200,000 claims (max supply 1 billion WORK).
- **Claim from your own wallet, within about 7 days.** A claim must confirm within 10,080 blocks of its
  anchor, and the miner's own wallet pays its network fee. On the public pool, solutions are claimed
  on [DPAYMARKET](https://dpaymarket.xyz/dogepow) from the wallet whose address mined them. A claim's
  work must meet the harder of its anchor's difficulty and the difficulty when it is claimed.
- **Difficulty** starts at 1,000,000 and retargets every 720 blocks (about 12 hours) toward one claim
  every 10 blocks, about one every 10 minutes like Bitcoin (at most 4× per step), so the reward halves
  about every 3.8 years. At most 20 claims count per block.
- **WORK lives on outputs.** A transfer message moves amounts between outputs; a spend without one
  moves it all to the first non-OP_RETURN output.

## Multi-token: deploys, token mining, pools and swaps

These rules are live from the same launch block, 6,505,000 ([SPEC.md](SPEC.md) §9–§15).

- **Deploy.** Anyone can deploy a token with a `DEPLOY` message (`0x04`). It locks WORK, by ticker
  length: 1,000 WORK for 1 character, 500 for 2, 100 for 3, 50 for 4, and 10 for 5–12. The locked WORK
  seeds the token's pool. The deployer sets the ticker (1–12 of `A`–`Z`, `0`–`9`; `WORK` is reserved),
  divisibility (0–8), reward per claim, maximum number of claims, starting difficulty, halving interval,
  and an optional `claim_work` (WORK each claim adds to the pool). The supply plus the 10% mint-out pool
  floor must fit in 64 bits: `max_supply + max(1, max_supply / 10) ≤ 2^64 − 1`.
- **Mine a deployed token.** Each token has its own difficulty, reward schedule and claim count, and
  its own commitment: the merkle root hashes `"dogepow-token" | token_id` in front of the WORK
  preimage, so a solution for one token never counts for another. A token claim (`TOKEN_CLAIM`, `0x05`)
  must use an anchor at or after both the launch block and the token's deploy block, so nobody can
  pre-mine a token before its deploy confirms. At most 20 claims per block count for each token.
- **Automatic pool at mint-out.** When a token's last claim lands, the protocol mints a floor of
  `max(1, minted / 10)` tokens into the pool next to the locked WORK and opens the WORK/TOKEN pool. The
  LP shares of that opening liquidity (`locked_lp`) belong to the protocol and can never be withdrawn.
- **Swap** (`SWAP`, `0x07`): a constant-product swap between WORK and the token, in either direction,
  with a 1% fee that stays in the pool.
- **Liquidity** (`POOL_ADD` `0x08`, `POOL_REMOVE` `0x09`): adding liquidity is rejected until the pool
  has opened at mint-out, which protects the locked WORK. After that, anyone can add liquidity for LP
  shares or remove their own liquidity. LP shares live on outputs like tokens.
- **Transfers.** `TOKEN_EDICT` (`0x06`) moves a deployed token; `POINTER` routes the remainder of every
  token and LP share.

## For mining pools

Pools can run DogePoW alongside what they already do; the code here is MIT-licensed.

- **The job is ordinary stratum v1.** `bridge/bridge.py` shows the whole mapping: `mining.notify`
  carries the anchor as prevhash, a 26-byte coinb1 (`DPW` 01, network byte, script type,
  hash160), the extranonces and a 1-byte coinb2, with no merkle branches. Version rolling (BIP320)
  is allowed; ntime may be rolled within 2 hours of the anchor's time.
- **Deployed tokens too.** For a deployed token, coinb1 is 43 bytes: the 17-byte prefix
  `"dogepow-token" | token_id` followed by the 26-byte WORK coinb1. On the public pool, a miner picks
  the token with the stratum username `address.worker` with password `x,t=TICKER` (Solo) or `pps,t=TICKER` (PPS).
- **Payout is in the work.** The hash160 in coinb1 is the address the claim pays. A pool that pays
  out by shares puts *its own* address there, claims every solution itself, and then splits the
  WORK to its miners with transfer messages (one transaction can pay many outputs). A pool that
  works like this bridge puts each miner's address in their own jobs, so every solution pays the
  miner directly.
- **Claims are time-limited.** A claim must be mined within 10,080 blocks (about 7 days) of its anchor,
  and only 20 claims count per block, so spread claims over blocks. Each claim is a normal Dogecoin
  transaction (the OP_RETURN, the payout output, e.g. 0.01 DOGE, which Dogecoin Core relays, and the
  fee); anyone can pay for it, since only the committed address can receive the reward.
- **Targets** come from the index: `GET https://thedoginalsexplorer.com/v1/dogepow/target/<anchor height>`
  returns the compact bits for an anchor, or run `reference/indexer.py` against your own node.
- **Not merged mining.** A DogePoW header is not a Bitcoin block header, so hashes spent on DogePoW
  are not also spent on Bitcoin; a pool switches hash rate to it like any other coin.

## Mining with a Bitaxe through the bridge

The bridge turns the Dogecoin chain into stratum jobs. It needs a Dogecoin node (its
`dogecoin.conf` gives the bridge RPC access).

1. **Let the Bitaxe reach the bridge.** The bridge listens on 127.0.0.1 unless told otherwise. To
   accept miners, allow the port through Windows Firewall once, in an **administrator**
   PowerShell. `-Profile Any` matters: Windows often marks home Wi-Fi as a *Public* network, and a
   rule for Private networks only would silently block every miner.

   ```powershell
   New-NetFirewallRule -DisplayName "DogePoW bridge" -Direction Inbound -Protocol TCP -LocalPort 3334 -Action Allow -Profile Any
   ```

   For miners outside your home, also forward TCP 3334 on your router to this computer.

2. **Start the bridge:**

   ```powershell
   python bridge\bridge.py --conf "C:\path\to\dogecoin.conf" --bind 0.0.0.0 --port 3334
   ```

   On mainnet it follows the launch: before block 6,505,000 it hands out no work, and afterwards it
   follows the protocol difficulty through the reference indexer. `--no-launch --difficulty 0.001`
   is a test mode with frequent (unclaimable) solutions.
   Facing the internet, it refuses connections past `--max-clients` (default 2,000), drops
   connections that send nothing for `--idle-seconds` (default 600), and answers malformed requests
   with an error instead of failing.

3. **Point the Bitaxe at it** (AxeOS → Settings): stratum URL = the bridge's address, port 3334,
   user = **your Dogecoin address** (`D…` or `A…`, optionally `.workername`), password `x`. To mine a
   deployed token instead of WORK, use `address.worker` with password `x,t=TICKER` (Solo) or `pps,t=TICKER` (PPS) (optionally `address.TICKER.workername`). The
   public pool is `stratum+tcp://pool.dpaymarket.xyz:3334`: password `x` is Solo (no pool fee, you claim
   your own solutions on [DPAYMARKET](https://dpaymarket.xyz/dogepow)), and password `pps` is
   Pay-Per-Share (2% pool fee, paid per accepted share in WORK or the deployed token).

4. **Solutions** are written to `bridge\solutions.jsonl` with the exact claim outputs, and
   `bridge\verify_claims.py` checks them independently. The public pool stops there: each miner claims
   their solutions from their own wallet on DPAYMARKET, which reads this file (`DOGEPOW_SOLUTIONS` in
   its `.env`) and checks every solution again. With `--broadcast` the bridge instead sends each
   claim from the node's wallet. On mainnet that spends real DOGE (0.01 DOGE to the payout plus the
   network fee), so it also needs `--spend-real-doge`; `--max-fee` (default 1 DOGE) caps the fee of
   any one claim.
   Claims go out from a queue: never more than `--max-claims-per-block` (default 20, the protocol's
   per-block maximum) of them waiting in the mempool at once, so none is voided by the cap; a
   solution whose anchor goes stale while it waits is dropped unsent; and once the last 24 hours of
   claims cost `--max-doge-per-day` (default 100 DOGE, 0 = no limit) the rest are dropped unsent.
   Claims are funded only from wallet coins of `--min-funding-coin` (default 5 DOGE) or more;
   smaller coins, which may carry inscriptions or tokens, are locked. Each
   drop is logged and recorded in `solutions.jsonl` with its reason. After a reorg the bridge rewinds
   its index to a checkpoint 12+ blocks back (or reads again from the launch block if the reorg is
   deeper).

## Testing on regtest

`regtest/e2e.py` runs a bridge against a private regtest node (`regtest/data/dogecoin.conf`, not
included: `regtest=1`, `server=1`, an rpcuser/rpcpassword, `rpcport=18332`), mines with the CPU test
miner, broadcasts claims (regtest coins are worthless), makes transfers, a burn and a malformed
message, and checks the reference indexer's result. `regtest/export_fixture.py <launch> <dir>` writes
the chain to a fixture, and the Rust indexer's tests replay it (in a checkout of
[thedoginalsexplorer/indexers](https://github.com/thedoginalsexplorer/indexers)):

```powershell
$env:DOGEPOW_FIXTURE = "<dir>"; cargo test -p dogeord-indexer --lib dogepow -- --include-ignored
```

`regtest/multitoken.py` tests deploys, token claims, swaps, liquidity and the mint-out pool against the
reference indexer. `regtest/adversarial.py` builds hostile transactions by hand (wrong network byte, work stolen for
another address, bad times and versions, stale and early anchors, every kind of malformed message,
duplicate solutions, 21 claims in a block, a claim across a retarget) and checks each verdict;
`fixtures/adversarial` is that chain as a fixture, so the Rust replay above can be run on it straight
away (set `DOGEPOW_FIXTURE` to the full path of `fixtures\adversarial`). `regtest/bridge_limits.py` checks the bridge's
reorg handling, per-block cap and daily budget.
