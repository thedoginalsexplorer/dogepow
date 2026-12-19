# DogePoW — mined tokens on Dogecoin (draft 0.1)

> The protocol is called **DogePoW** and its base token **WORK** (names kept for launch). Mainnet
> launches at block **6,505,000**, and it launches as a **multi-token** protocol: WORK (token id 0),
> permissionless deployed tokens that are each mined with their own proof of work, and automatic
> WORK/TOKEN liquidity pools and swaps (§9–§15) are all live from that block. The parameters in §2 are
> the launch values.

## 1. The idea

DogePoW is a protocol for tokens on Dogecoin that can only come into existence by proof of work. Its
base token is WORK. Anyone with SHA-256 hardware — a Bitaxe, a Bitcoin ASIC, a GPU or a CPU — hashes
for it, or mines from a phone or computer in the browser. A valid solution is claimed in an ordinary
Dogecoin transaction, and every indexer that follows this spec credits the same reward to the same coin.

From the same launch block, WORK is also the fuel of a multi-token protocol: anyone can lock WORK to
deploy another token (§10). Each deployed token is mined with its own SHA-256d proof of work (§11).
When a token is mined out, the protocol opens a WORK/TOKEN liquidity pool for it by itself (§11.4),
where anyone can swap (§13.1) or add and remove liquidity (§13.2–§13.3). There is no premine and no
team allocation for WORK or for any deployed token.

Design goals:

- **Stock miners work.** The work is an 80-byte, Bitcoin-shaped header, so a miner that speaks stratum v1
  mines WORK, or any deployed token, through a stratum bridge (§8) with no firmware change. Checked against ESP-Miner
  (Bitaxe): it accepts arbitrary coinbase bytes and an arbitrary prevhash, and rolls the BIP320 version bits.
- **Solutions can't be stolen.** The payout script is hashed into the work. Copying a claim from the
  mempool only pays the original miner.
- **No precomputation.** Every solution names a recent Dogecoin block (the anchor) and expires about a week later.
- **Mistakes don't burn tokens.** A malformed message is ignored, and its tokens go to the default output (§6).
- **Everything is deterministic.** Difficulty, rewards and balances follow from the chain alone.

## 2. Parameters

| Name | Value | Meaning |
|---|---|---|
| `LAUNCH_HEIGHT` | 6,505,000 (mainnet, set 2026-12-17) | First block that may be an anchor |
| `ANCHOR_WINDOW` | 10,080 blocks | A claim must confirm within 10,080 blocks (about 7 days) of its anchor, so miners can claim from their own wallets when they like (regtest: 30) |
| `TIME_WINDOW` | 7200 s | Header time must be in `[anchor_time, anchor_time + 7200]` |
| `EPOCH` | 720 blocks | Difficulty period (~12 hours; regtest: 20) |
| `BLOCKS_PER_CLAIM` | 10 | The difficulty aims for one claim every 10 blocks, about one every 10 minutes like Bitcoin's blocks (divides `EPOCH`; regtest: 2) |
| `MAX_PER_BLOCK` | 20 | Valid claims counted per block; later ones in the block are void |
| `START_DIFFICULTY` | 1,000,000 | About one solution an hour for one 1.2 TH/s Bitaxe |
| `DECIMALS` | 8 | WORK amounts are integers of 10⁻⁸ WORK |
| `REWARD_0` | 2,500 WORK | Reward for each of the first `HALVING` claims |
| `HALVING` | 200,000 claims | The reward halves after every 200,000 valid claims |
| Max supply | → 1,000,000,000 WORK | Sum of the halving series (999,999,999.974 WORK in base units, over 38 halvings); the reward stops when it rounds to 0 |

At one claim every 10 blocks (about 144 a day), each halving period lasts about 3.8 years, close to Bitcoin's 4.

The multi-token rules (§9–§13) add these launch values:

| Name | Value | Meaning |
|---|---|---|
| Deploy cost | 25,000 / 12,500 / 2,500 / 1,250 / 250 WORK | WORK locked by a DEPLOY, by ticker length 1 / 2 / 3 / 4 / 5–12 (§10); it seeds the token's pool |
| Supply bound | `max_supply + max(1, max_supply / 10) ≤ 2^64 − 1` | `max_supply = per_claim × max_claims`; the mint-out pool floor must fit in 64 bits too (§10) |
| Token anchor | `max(LAUNCH_HEIGHT, deploy_height) ≤ anchor` | A token claim cannot use an anchor from before its DEPLOY confirmed (§11.3) |
| `MAX_PER_BLOCK` per token | 20 | Counted separately for each token, and separately from WORK (§11.3) |
| Mint-out pool floor | `max(1, minted / 10)` | Tokens minted into the pool when the protocol opens it at mint-out (§11.4) |
| `locked_lp` | `isqrt(pool_work × pool_token)` at mint-out | LP shares held by the protocol, so the opening liquidity is permanent (§11.4) |
| Swap fee | 1% | Stays in the pool (§13.1) |
| `POOL_ADD` before mint-out | rejected | Nobody can add to, or take, a token's locked WORK before its pool opens at mint-out (§13.2) |

## 3. The work

### 3.1 Preimage (the stratum "coinbase")

```
coinb1      = "DPW" | 0x01 (protocol version) | network | script_type | hash160      26 bytes
extranonce1 = 4 bytes   chosen by the bridge, unique per connection
extranonce2 = 4 bytes   rolled by the miner
coinb2      = 0x00      1 byte (ESP-Miner refuses an empty coinb2)

preimage    = coinb1 | extranonce1 | extranonce2 | coinb2                           35 bytes
merkle_root = SHA256d(preimage)          (no merkle branches)
```

- `network`: `0x01` mainnet, `0x02` testnet, `0x03` regtest.
- `script_type`: `0x00` P2PKH, `0x01` P2SH.
- `hash160`: the 20-byte hash in the payout script.

So `script_type | hash160` names exactly one Dogecoin script, and the reward can only go there.

### 3.2 Header

The header uses Bitcoin's 80-byte layout and byte order:

| Field | Bytes | Rule |
|---|---|---|
| version | 4, LE | `(version & ~0x1FFFE000) == 0x20000000` (BIP320 rolling allowed) |
| prev_hash | 32 | Hash of the anchor block, in internal byte order |
| merkle_root | 32 | §3.1 |
| time | 4, LE | `anchor_time ≤ time ≤ anchor_time + TIME_WINDOW` |
| bits | 4, LE | Compact form of the target for the anchor's epoch (§5) |
| nonce | 4, LE | Free |

A solution is valid work when `SHA256d(header)`, read as a little-endian 256-bit integer, is
`≤ target(anchor_height)`. This is exactly how a Bitcoin block hash is checked against its target.

## 4. Claiming a solution

A claim is a Dogecoin transaction whose DogePoW message (§6) has a CLAIM section:

```
0x01 | out (1 byte) | version (4 LE) | anchor_height (4 LE) | time (4 LE)
     | extranonce1 (4) | extranonce2 (4) | nonce (4 LE)                         26 bytes
```

`out` is the output that receives the reward. An indexer rebuilds the header from the claim, using:

- the anchor block's hash and time at `anchor_height`;
- `script_type | hash160` read from output `out`;
- `bits` from §5.

The claim is **valid** when all of these hold:

1. The message is well-formed (§6), and output `out` exists and is P2PKH or P2SH.
2. `LAUNCH_HEIGHT ≤ anchor_height < claim_height` and `claim_height − anchor_height ≤ ANCHOR_WINDOW`.
3. The version and time rules in §3.2 hold.
4. The work hash is at or below the claim target (§5): the harder of the anchor's target and the
   target in force at `claim_height`.
5. The same work hash has never had a valid claim before. Claims are taken in chain order, block by
   block and transaction by transaction.
6. Fewer than `MAX_PER_BLOCK` valid claims come earlier in the same block.

A valid claim adds `reward(n)` WORK to output `out`, where `n` counts the valid claims before it.
`reward(n) = REWARD_0 >> (n / HALVING)` in base units. When that reaches 0, claims are still recorded but mint nothing.

An invalid claim mints nothing, and the rest of its message still applies.

Anyone may broadcast a claim, because only output `out` can receive the reward. A miner, a bridge or a
wallet can therefore pay the fee. Normally the miner's own wallet claims: output `out` pays the miner's
own address, so the claim costs the miner only the network fee.

## 5. Difficulty

The targets are 256-bit integers. `DIFF1 = 0xFFFF × 2²⁰⁸`, Bitcoin's difficulty-1 target.

- **Epochs:** epoch `e` covers blocks `[LAUNCH_HEIGHT + EPOCH·e, LAUNCH_HEIGHT + EPOCH·(e+1))`.
- **Starting target:** `T₀ = DIFF1 / START_DIFFICULTY`.
- **Adjustment:** when epoch `e` ends, let `C` be the number of valid claims confirmed in its blocks. Then
  `T_{e+1} = T_e × (EPOCH / BLOCKS_PER_CLAIM) / max(C, 1)`, that is `T_e × 72 / max(C, 1)` on mainnet.
  This is integer arithmetic: `EPOCH / BLOCKS_PER_CLAIM` is exact, then multiply first, then divide.
- **Clamps:** the new target is clamped to `[T_e / 4, T_e × 4]` and to at most `DIFF1`.
- **Rounding:** each epoch's target is rounded down through compact `bits`, so the target in force is
  `bits_to_target(target_to_bits(T))`.
- **Which `T_e`:** `T_e` in the formula is the target in force for epoch `e`, the already-rounded value
  (`T₀` too). The steps run in this order: multiply by `EPOCH / BLOCKS_PER_CLAIM`, divide by `max(C, 1)`,
  clamp to `[T_e / 4, T_e × 4]` (both integer division and multiplication of the rounded `T_e`), cap at
  `DIFF1`, then round through compact `bits`. An indexer that carries an unrounded target drifts within a
  few epochs.
- **Which target applies:** the header's `bits` are always the target of the epoch containing the
  anchor (that is what the miner hashed). The work hash must be at or below the **claim target**:
  `min(T_anchor_epoch, T_claim_epoch)`, where the claim epoch is the one containing `claim_height`.
  Mining on an old anchor from an easier epoch therefore gains nothing. If the difficulty rises before a
  solution is claimed, only solutions that also meet the new target still count (if it doubles, about
  half); if it falls, nothing changes.

Every anchor is at or after the end of the epoch whose count sets its target, so the target is always
known before anyone mines on that anchor.

## 6. The DogePoW message (WORK rules)

A transaction carries at most one DogePoW message: the first output whose script is
`OP_RETURN <one push>`, where the push starts with `"DPW" | 0x01`. Dogecoin relays at most 80 bytes of
OP_RETURN data.

**One push** means the script is `OP_RETURN` (`0x6a`) followed by exactly one push and nothing else: a
direct push (opcode `0x01`–`0x4b`, that many bytes) or `OP_PUSHDATA1` (`0x4c`, a length byte, that many
bytes, up to 255; a non-minimal `OP_PUSHDATA1` still counts). The bytes after the opcode must be exactly
the pushed length. `OP_PUSHDATA2`, `OP_PUSHDATA4`, `OP_0`, the small-number opcodes, or anything after the
push make the output not a WORK message.

**Coinbase transactions** carry no WORK message: indexers skip them. (A coinbase has no inputs that could
hold WORK, so this only means a CLAIM, DEPLOY or other section in a coinbase OP_RETURN does nothing.)

The rest of the push is a list of sections. This section defines the three WORK sections; the
multi-token sections `0x04`–`0x09` are in §9.1, and the full allocation across WORK, deployed tokens
and LP shares is in §9.3.

| Section | Layout |
|---|---|
| CLAIM | `0x01` + 25 bytes (§4); at most one per message |
| EDICT | `0x02` \| varint output \| varint amount |
| POINTER | `0x03` \| varint output; at most one per message |

Varints are unsigned LEB128, at most 10 bytes long, with no non-minimal encodings.

### Allocation

1. Add up the WORK held by every input.
2. Apply the edicts in order. Each moves `min(amount, unallocated)` to its output, and `amount = 0` means
   everything still unallocated. An edict may name the OP_RETURN output to burn on purpose.
3. A valid CLAIM's reward goes to its own `out`, separately from the edicts.
4. Whatever is left goes to the POINTER output if one is given. Otherwise it goes to the first output that
   is not OP_RETURN. If there is no such output, it is burned.

**A malformed message mints nothing and allocates nothing.** That covers an unknown section, a truncated
field, a second CLAIM or POINTER, or any output index that doesn't exist. All of the inputs' WORK then goes
to the first output that is not OP_RETURN. This differs from Runes and Bones, where a malformed message
burns everything.

A transaction with no DogePoW message moves its inputs' WORK to the first output that is not OP_RETURN.

## 7. Worked example

Anchor: Dogecoin block 6,502,600 (`4d6ed106…43c1a1`, time 1797532222). Payout: a dummy P2PKH hash of
twenty `0x11` bytes. The target is deliberately easy (`bits 1f100000`, about 1 in 4,096) so it solves at once.

```
coinb1       4450570101001111111111111111111111111111111111111111
extranonce1  00000001     extranonce2  00000000     coinb2  00
merkle_root  d23219532f658c247874978066206613cf52bd1858edbd089de51a0342512df1  (internal order)
header       00000020a1c143e65548c1caed2ba40bc629b18567fe2e5b00bf8ed9b282e9c206d16e4d
             d23219532f658c247874978066206613cf52bd1858edbd089de51a0342512df1
             7a2a246b 0000101f 58080000          (time 1797532282, nonce 2136)
work hash    000c08c1f50b8cfce879ff304141716e80fdbd514e914160595b9d089db7ad2e  (display order)
claim output 6a1e44505701010100000020c83863007a2a246b000000010000000058080000   (30 data bytes)
```

`reference/dogepow.py` and `reference/example.py` reproduce these values.

## 8. Mining through a stratum bridge

A bridge is a small stratum v1 server. A miner points at it like any pool, with its Dogecoin address as
the username. To mine a deployed token instead of WORK, the username is the address followed by the
token's ticker, `address.worker` with password `x,t=TICKER` (Solo) or `pps,t=TICKER` (PPS) (optionally followed by `.workername`).

- **`mining.subscribe`:** returns a unique 4-byte `extranonce1`, and `extranonce2_size = 4`.
- **`mining.configure`:** grants version rolling with mask `1fffe000`.
- **`mining.notify`:** sent on every new Dogecoin block, with `clean_jobs = true`:
  - `prevhash`: the new block's hash, in stratum's word-swapped hex;
  - `coinb1`: built for that miner's address;
  - `coinb2`: `00`;
  - merkle branches: none;
  - `version`: `20000000`;
  - `nbits`: the current target;
  - `ntime`: the anchor's time.
- **`mining.set_difficulty`:** a low share difficulty, so the miner's hashrate shows. Shares that also meet
  the real target are solutions.
- **On a solution:** a share that meets the claim target the next block will use is a solution. The
  bridge records it (the claim message and outputs) for the miner's wallet to claim within
  `ANCHOR_WINDOW` blocks.
  - Claim outputs: `[0]` the OP_RETURN with `out = 1`; `[1]` 0.01 DOGE to the miner's script (Dogecoin Core wallets refuse smaller outputs); `[2]…` change.
  - With `--broadcast` a bridge can instead claim straight away and pay from its own coins.
  - Nobody but the miner can take the reward: output 1 is fixed by the work.
- **The public pool:** `stratum+tcp://pool.dpaymarket.xyz:3334` (also `pool.doginals.store:3334`)
  runs this bridge without `--broadcast`. It mines WORK and every deployed token, and offers two modes:
  - **Solo** (password `x`): no pool fee. Its solutions are claimed from each miner's own wallet on
    DPAYMARKET (`dpaymarket.xyz/dogepow`, also `doginals.store/dogepow`), which pays the network fee from
    that wallet.
  - **Pay-Per-Share (PPS)** (password `pps`): each accepted share earns its exact expected value of the
    token being mined, less a 2% pool fee. It covers WORK and deployed tokens whose `claim_work` is 0.
    The pool claims its own PPS solutions, and miners withdraw their balance from DPAYMARKET. Withdrawals
    are two-party transactions that the miner signs and funds, so the pool operator never has to pay.
  See `pool/` for how it is hosted.

Some scale numbers at the starting difficulty:

- One Bitaxe (~1.2 TH/s): about one solution an hour.
- A 100 TH/s machine: about 1.4 solutions a block, ten times the aim. Within two epochs (about a day)
  the difficulty rises until about one claim every 10 blocks is valid.

## 9. Multi-token DogePoW: overview

From the launch block (6,505,000 on mainnet) DogePoW is multi-token: besides WORK, anyone can deploy
tokens, mine them, and trade them in automatic WORK/TOKEN pools. Every rule in
§1–§8 for WORK (token id 0) is unchanged: the wire format of CLAIM, EDICT and POINTER, the WORK merkle root,
rewards, difficulty and allocation. A message that uses only sections `0x01`–`0x03` is processed exactly as
before, including the malformed-message rule.

- Anyone can **deploy** a token by locking WORK (§10). Each deployed token is **mined with its own SHA-256d
  proof of work** (§11), with its own difficulty, reward schedule and claim count.
- Deployed tokens live on outputs like WORK and move with `TOKEN_EDICT` and `POINTER` (§12).
- Each token can have a constant-product **WORK / TOKEN pool** with a 1% fee: `SWAP`, `POOL_ADD` and
  `POOL_REMOVE` (§13). When a token is mined out, the protocol opens its pool itself (§11.4).
- There is no premine and no team allocation for any token.

All amounts are integers in the token's base units (10^-divisibility). All arithmetic is integer arithmetic.

### 9.1 Sections

| Section | Name | Layout |
|---|---|---|
| `0x04` | DEPLOY | `0x04` \| ticker_len (1 byte) \| ticker \| divisibility (1 byte) \| per_claim \| max_claims \| start_difficulty \| halving_claims \| claim_work |
| `0x05` | TOKEN_CLAIM | `0x05` \| token_id \| out (1 byte) \| version (4 LE) \| anchor_height (4 LE) \| time (4 LE) \| extranonce1 (4) \| extranonce2 (4) \| nonce (4 LE) |
| `0x06` | TOKEN_EDICT | `0x06` \| token_id \| output \| amount |
| `0x07` | SWAP | `0x07` \| token_id \| direction (1 byte) \| amount_in \| min_out \| output |
| `0x08` | POOL_ADD | `0x08` \| token_id \| work_in \| token_in \| min_lp \| output |
| `0x09` | POOL_REMOVE | `0x09` \| token_id \| lp_amount \| min_work \| min_token \| output |

Fields without a size are varints (§6). Sections may appear in any order and, except CLAIM (at most one)
and POINTER (at most one), any number of times. Sections are applied in the order they appear.

### 9.2 Malformed messages and rejected sections

A message is **malformed** if it has an unknown section (`0x00`, or `0x0a` and up), a truncated field, a
non-minimal or oversized varint, a second CLAIM or POINTER, a DEPLOY ticker length outside 1–12, a SWAP
direction above 1, a SWAP `amount_in` of 0, a POOL_ADD `work_in` or `token_in` of 0, a POOL_REMOVE
`lp_amount` of 0, or any output index that does not exist. A malformed message does nothing: as in §6,
every token and every LP share held by the inputs goes to the first output that is not OP_RETURN (or is
burned if there is none).

A section that is well-formed but cannot be carried out (for example a deploy of a ticker that exists, or a
swap below `min_out`) is **rejected** on its own: it changes nothing, and the other sections still apply.

### 9.3 Allocation across tokens

Each transaction keeps, for every token (WORK included) and for every pool's LP shares, an **unallocated**
amount: what the inputs hold.

- EDICT (`0x02`) moves unallocated WORK; TOKEN_EDICT moves the named token. `amount = 0` means everything
  still unallocated.
- DEPLOY, a TOKEN_CLAIM with `claim_work > 0`, SWAP and POOL_ADD take their WORK or tokens from the
  unallocated amounts, so an earlier edict can leave too little.
- A valid WORK CLAIM's reward and a valid TOKEN_CLAIM's reward go to their own `out`.
- SWAP, POOL_ADD and POOL_REMOVE credit their results directly to their `output`.
- At the end, every unallocated remainder, for every token and every LP share, goes to the POINTER output
  if one is given, otherwise to the first output that is not OP_RETURN, otherwise it is burned. This holds
  for a message with only legacy sections too, and for a transaction with no message.
- Anything credited to an OP_RETURN output is burned. Burned LP shares are destroyed without withdrawing
  reserves, and they stay counted in `lp_total`: burning LP never lowers `lp_total`, so burned shares act
  like `locked_lp` from then on.

### 9.4 Largest messages

Largest OP_RETURN payload (`DPW` `0x01` plus the section), with a 12-byte ticker and every varint at its
10-byte maximum:

| Message | Bytes |
|---|---|
| DEPLOY | 69 |
| TOKEN_CLAIM (a token id up to 2^32−1 takes 5 bytes) | 40 |
| TOKEN_EDICT | 35 |
| SWAP | 46 |
| POOL_ADD | 55 |
| POOL_REMOVE | 55 |

All fit Dogecoin's 80-byte OP_RETURN relay limit.

## 10. DEPLOY (`0x04`)

| Field | Rule |
|---|---|
| ticker | 1–12 bytes, each `A`–`Z` or `0`–`9`; unique; `WORK` is reserved |
| divisibility | 0–8 |
| per_claim | above 0, base units: the reward of each of the token's first claims |
| max_claims | above 0: the token's claims stop after this many valid claims |
| start_difficulty | 1 or more |
| halving_claims | 0 means the reward never halves; otherwise it halves every this many valid claims |
| claim_work | WORK base units taken from the inputs by each valid claim of this token and added to its pool; 0 for pure proof of work |

Let `max_supply = per_claim × max_claims`. Then `max_supply` plus the mint-out pool floor
`max(1, max_supply / 10)` (§11.4) must be at most 2^64−1, so the token's total supply always fits in
64 bits.

**Deploy cost by ticker length**, in WORK, taken from the transaction's unallocated WORK and locked into
the new token's `pool_work` reserve:

| Ticker length | Cost |
|---|---|
| 1 | 25,000 WORK |
| 2 | 12,500 WORK |
| 3 | 2,500 WORK |
| 4 | 1,250 WORK |
| 5–12 | 250 WORK |

The deploy is rejected, and nothing is taken, when the ticker has a character outside `A`–`Z` and `0`–`9`,
is `WORK`, is already deployed, divisibility is above 8, `per_claim` or `max_claims` is 0,
`max_supply + max(1, max_supply / 10)` is above 2^64−1, `start_difficulty` is 0 or so high that the starting target rounds to 0, or the
unallocated WORK is below the cost.

A successful deploy assigns the next **token id**, a number starting at 1 (0 is WORK), in block and
transaction order. Deploying does not mint any of the token: its supply comes only from its claims, plus
the pool floor of §11.4.

## 11. TOKEN_CLAIM (`0x05`): mining a deployed token

### 11.1 The work

The header is the same 80-byte header as §3.2, but the merkle root commits to the token id:

```
preimage    = "dogepow-token" | token_id (4 bytes LE) | "DPW" | 0x01 | network | script_type | hash160
              | extranonce1 | extranonce2 | 0x00                                   13 + 4 + 35 bytes
merkle_root = SHA256d(preimage)
```

Because the token id is hashed in, a solution for one token never meets another token's commitment, and a
WORK solution (whose preimage has no domain prefix) never meets a token's. Token ids above 2^32−1 name no
token.

Pools and miners use the same stratum mapping as §8: `coinb1` is 43 bytes, the 17-byte prefix
`"dogepow-token" | token_id` followed by the 26-byte WORK coinb1.

### 11.2 Difficulty

Each token has its own targets, on the same epochs as WORK (720 blocks on mainnet, counted from
`LAUNCH_HEIGHT`).

- **Starting target:** `rounded(min(MAX_TARGET / start_difficulty, MAX_TARGET))`, where `MAX_TARGET` is the
  network's maximum target (`DIFF1` on mainnet) and `rounded` rounds down through compact bits.
- **Epochs before the deploy** use the starting target. At the end of each epoch the token retargets like
  WORK (§5): `T × 72 / max(C, 1)` on mainnet, where `C` is the token's valid claims in the epoch, clamped
  to 4× either way.
- A claim's work must be at or below the harder of the anchor epoch's target and the claim epoch's target.

### 11.3 Validity and reward

A TOKEN_CLAIM is valid when:

1. `token_id` names a deployed token.
2. Output `out` exists and is P2PKH or P2SH.
3. The anchor is in the window: `max(LAUNCH_HEIGHT, deploy_height) ≤ anchor < claim_height` and within `ANCHOR_WINDOW` (so no one can pre-mine a token on an older anchor before its DEPLOY confirms).
4. The version and time rules of §3.2 hold.
5. The work hash meets the claim target (§11.2).
6. This token has not already accepted this work hash.
7. The token has had fewer than `max_claims` valid claims.
8. The token has fewer than `MAX_PER_BLOCK` (20) valid claims earlier in the same block. This limit counts
   each token separately, and separately from WORK.
9. If `claim_work > 0`, the unallocated WORK is at least `claim_work`.

A valid claim mints `reward = per_claim >> (claims_before / halving_claims)` (just `per_claim` when
`halving_claims` is 0; 0 once the shift reaches 64) to output `out`, counts the claim, and, if
`claim_work > 0`, moves `claim_work` WORK from unallocated to the token's `pool_work`.

### 11.4 Auto-pool at mint-out

Right after a valid claim makes the token's claims equal `max_claims`, if the token's pool is not open and
`pool_work > 0`:

- `floor = max(1, minted / 10)`, where `minted` is the token minted by its claims so far;
- `floor` new tokens are minted into the pool: `pool_token += floor`;
- `locked_lp = isqrt(pool_work × pool_token)`. If that is 0 the floor is taken back and the pool stays
  closed; otherwise `lp_total += locked_lp` and the pool opens.

`locked_lp` belongs to the protocol and is never credited to an output, so no one can withdraw it.

## 12. TOKEN_EDICT (`0x06`) and POINTER

TOKEN_EDICT moves `min(amount, unallocated)` of `token_id` to `output`; `amount = 0` means all of it.
`token_id = 0` moves WORK, like EDICT. A TOKEN_EDICT for a token id that does not exist is ignored.
POINTER (`0x03`) is unchanged in format and routes the unallocated remainder of every token and every LP
share (§9.3).

## 13. Pools

Each token has `pool_work`, `pool_token`, `lp_total`, `locked_lp` and `open`. `pool_work` starts with the
deploy cost and grows by `claim_work`. LP shares are held on outputs, like tokens.

### 13.1 SWAP (`0x07`)

`direction` 0 sells WORK for the token, 1 sells the token for WORK. The swap is rejected, changing
nothing, when the token does not exist, the pool is not open, the unallocated input is below `amount_in`,
or the result fails a check below.

```
eff        = amount_in × 99 / 100
amount_out = eff × reserve_out / (reserve_in + eff)
```

`reserve_in` and `reserve_out` are the reserves on the input and output sides. The swap is rejected when
`amount_out` is 0, `amount_out ≥ reserve_out`, or `amount_out < min_out`. Otherwise the whole `amount_in`
is added to the input reserve (the 1% fee stays in the pool), `amount_out` is taken from the output
reserve, and `amount_out` is credited to `output`.

### 13.2 POOL_ADD (`0x08`)

Rejected when the token does not exist, or the unallocated WORK or token is below `work_in` or
`token_in`. It is also rejected (`pool opens at mint-out`) while the pool is not open and either the
token is not mined out yet (`claims < max_claims`) or `lp_total = 0` and `pool_work > 0`. So nobody can
add liquidity before mint-out, and the locked deploy WORK and `claim_work` cannot be taken by an early
liquidity provider. A pool that the protocol could not open at mint-out (its `locked_lp` would be 0,
§11.4) stays closed to `POOL_ADD` as well.

Otherwise, for a pool that has opened at mint-out:

- **Pool not open, and it is not the case above:** for example every LP share was burned, or a reserve
  was emptied. The pool reopens with `work_in` and `token_in`, on top of any dust left in the reserves.
  `lp = isqrt(work_in × token_in)`.
- **Pool not open, with `lp_total > 0` and both reserves above 0** (closed by a removal that emptied one
  reserve while shares remain), or **pool open**:

```
lp        = min(work_in × lp_total / pool_work, token_in × lp_total / pool_token)
used_work = ceil(lp × pool_work / lp_total)
used_tok  = ceil(lp × pool_token / lp_total)
```

  Only `used_work` and `used_tok` are taken; the rest stays unallocated.

The add is rejected when `lp` is 0 or below `min_lp`. Otherwise the used amounts go into the reserves,
`lp_total += lp`, the pool is open, and `lp` shares are credited to `output`.

### 13.3 POOL_REMOVE (`0x09`)

Rejected when the token does not exist, the pool is not open, or the unallocated LP shares of the inputs
are below `lp_amount`.

- If `lp_amount = lp_total` (only possible when the pool has no protocol-locked LP), the remover receives
  the exact reserves: `work_out = pool_work`, `token_out = pool_token`.
- Otherwise `work_out = lp_amount × pool_work / lp_total` and `token_out = lp_amount × pool_token / lp_total`.

Rejected when `work_out < min_work`, `token_out < min_token`, or both are 0. Otherwise the shares are
burned, the reserves fall by the outputs, and both amounts are credited to `output`.

**Closing.** After a removal, if `lp_total = 0` or either reserve is 0, the pool closes (`open = false`).
Dust left in the reserves stays there and is counted when the pool is reopened (§13.2).

**Protocol-locked liquidity.** The `locked_lp` of an auto-opened pool is part of `lp_total` but is held by
no output, so the LP shares users hold are at most `lp_total − locked_lp`, and `lp_amount = lp_total` is
never possible for such a pool. Users can withdraw only their own added liquidity.

## 14. Worked example: token commitment

Payout: P2PKH hash of twenty `0x11` bytes, as in §7. Mainnet, token id 1, extranonce1 `00000001`,
extranonce2 `00000000`.

```
preimage             646f6765706f772d746f6b656e010000004450570101001111111111111111111111111111111111111111000000010000000000
merkle_root_internal cb369309010997df6dce2dcb6d07db1f42bf3e9018fae5f37b52dbbb9c264a22
```

## 15. Indexer events for multi-token transactions

The reference indexer records, besides the WORK fields `in`, `out`, `burned` and `claim`: `deploys`,
`token_claims`, `swaps`, `pool_adds`, `pool_removes`, `pool_opened`, `tokens_in`, `tokens_out`,
`tokens_burned`, `lp_in`, `lp_out`, `lp_burned`, and `token_epoch` at epoch ends. A transaction whose
message uses only §6 sections and whose inputs carry no deployed token or LP share produces exactly the
events of §6. `vectors/multitoken.json` holds a synthetic regtest chain and the reference result.

## 16. Safety notes for wallets and markets

- WORK, deployed tokens and LP shares all sit on ordinary coins. A wallet that does not know DogePoW may
  spend such a coin as plain DOGE and move the WORK, tokens or LP shares on it by accident. Markets
  should guard these coins the way DPAYMARKET guards Bones and Dunes.
- Indexers must reach exactly the same answers. Releases should ship test vectors (§7) and replay checks.
- Reorgs: an indexer re-evaluates claims whenever the anchor or the claim block changes. It must keep
  the hash and time of the last `ANCHOR_WINDOW` blocks to check anchors.

## 17. Open questions

1. The final protocol name and the base token's ticker (WORK is kept for launch).
2. ~~Supply schedule~~: decided 2026-12-19, `REWARD_0` = 2,500 WORK, `HALVING` = 200,000 claims, 8 decimals
   (1,000,000,000 WORK max supply). Deploy costs scaled with it (one claim's reward deploys a 3-letter ticker).
3. ~~`LAUNCH_HEIGHT`~~: decided, mainnet block 6,505,000; tested on regtest instead of testnet.
4. ~~`BLOCKS_PER_CLAIM`~~: decided 2026-12-18, one claim every 10 blocks (halvings about every 4 years).
5. ~~Who pays claim fees~~: decided, in Solo mode each miner claims from their own wallet and pays the
   network fee; Solo takes no pool fee. Pay-Per-Share (§8) takes a 2% pool fee, and PPS withdrawals are
   funded by the miner.
