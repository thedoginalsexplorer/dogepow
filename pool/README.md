# Hosting the public DogePoW pool

The public pool is `stratum+tcp://pool.dpaymarket.xyz:3334` (also `pool.doginals.store:3334`). It mines
WORK and every deployed DogePoW token (stratum username `address.worker` with password `x,t=TICKER` (Solo) or `pps,t=TICKER` (PPS)), in Solo mode (password `x`)
or Pay-Per-Share (password `pps`, 2% pool fee).
It is the bridge from `../bridge/bridge.py`, running on the same machine as the Dogecoin node, behind a
small relay server so the node's home IP is never published.

```
miner ──► pool.dpaymarket.xyz:3334 ──► relay VPS ══ SSH reverse tunnel ══► node PC 127.0.0.1:3334 ──► bridge ──► dogecoind
          (DNS only, no proxy)         (port 3334)   (opened by the node PC)
```

- No router port-forward and no Windows Firewall opening: the node PC only makes an outgoing SSH
  connection.
- Cloudflare's proxy can't sit in front: it carries web traffic only, and stratum is plain TCP
  (Cloudflare Spectrum's arbitrary-TCP mode is an Enterprise feature). The DNS records are therefore
  **DNS only** (grey cloud) and point at the relay, not at the node.
- **The pool spends nothing.** It records every solution in `solutions.jsonl`, and each miner claims
  their own from their wallet on DPAYMARKET (`dpaymarket.xyz/dogepow`) within about 7 days (10,080
  blocks), paying the network fee themselves. The node's wallet is not used. Before the launch block
  it hands out no work.

## 1. The relay (Ubuntu VPS)

A dedicated account that can do one thing: hold port 3334 open for the tunnel. It has no shell and
can't open any other port.

```bash
useradd --system --create-home --shell /usr/sbin/nologin pooltunnel
install -d -m 700 -o pooltunnel -g pooltunnel /home/pooltunnel/.ssh
# one line, with the public half of the node PC's tunnel key:
echo 'restrict,port-forwarding,permitlisten="0.0.0.0:3334",command="/usr/sbin/nologin" ssh-ed25519 AAAA... dogepow-pool-tunnel' \
  > /home/pooltunnel/.ssh/authorized_keys
chown pooltunnel:pooltunnel /home/pooltunnel/.ssh/authorized_keys && chmod 600 /home/pooltunnel/.ssh/authorized_keys
```

Let that account (only that account) open the port on the public interface. Append this to the **end**
of `/etc/ssh/sshd_config`. Don't put it in `sshd_config.d/`: that folder is included near the top of
the main file, and a `Match` block there would swallow every setting after the include.

```
# DogePoW pool relay: the node PC holds a reverse tunnel; miners reach it on 3334
Match User pooltunnel
    GatewayPorts clientspecified
    AllowTcpForwarding remote
    PermitListen 0.0.0.0:3334
    PermitTTY no
    X11Forwarding no
    ClientAliveInterval 30
    ClientAliveCountMax 3
```

```bash
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak   # before editing
sshd -t && systemctl reload ssh                     # reload keeps existing sessions
ufw allow 3334/tcp comment 'DogePoW pool'
sshd -T -C user=pooltunnel,host=x,addr=1.2.3.4 | grep -Ei 'gatewayports|permitlisten'   # check
```

`ClientAliveInterval 30` makes the relay notice a dead tunnel within about 90 seconds, so the node PC
can open a new one quickly.

Through the tunnel every miner reaches the bridge from 127.0.0.1, so the bridge can't limit
connections per miner itself. Limit them on the relay instead: in `/etc/ufw/before.rules`, right
after the `-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` line, add

```
-A ufw-before-input -p tcp --dport 3334 --syn -m connlimit --connlimit-above 20 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
```

(and the same in `before6.rules` with `ufw6-before-input` and `--connlimit-mask 128`), then
`ufw reload`. One address can then hold at most 20 connections, plenty for a farm of miners.

## 2. DNS

An `A` record for each pool name, pointing at the relay, **DNS only**:

| Name | Type | Content | Proxy |
| --- | --- | --- | --- |
| `pool.dpaymarket.xyz` | A | relay IP | DNS only |
| `pool.doginals.store` | A | relay IP | DNS only |
| `pool.thedoginalsexplorer.com` | A | relay IP | DNS only |

## 3. The node PC (Windows)

1. Make the tunnel key and save the relay's host key (it was checked on the first SSH login):

   ```powershell
   ssh-keygen -t ed25519 -N '""' -C dogepow-pool-tunnel -f $HOME\.ssh\dogepow_tunnel
   ssh-keygen -F <relay ip> -f $HOME\.ssh\known_hosts | Select-String -NotMatch '^#' | Out-File -Encoding ascii pool\known_hosts
   ```

2. From an **administrator** PowerShell, run
   [install-dogepow-pool.ps1](install-dogepow-pool.ps1) `-Relay pooltunnel@<relay ip>`. It finds the
   bridge next to it, Python and nssm.exe ([nssm.cc](https://nssm.cc)) on `PATH`, and the node's
   `dogecoin.conf` in `%APPDATA%\Dogecoin`; pass `-Python`, `-Nssm`, `-NodeConf`, `-TunnelKey`,
   `-NodeService` (default `DogecoinCore`) and so on to change them. It installs two NSSM services that
   start with Windows and restart if they stop:
   - **DogePowTunnel:** `ssh -N -R 0.0.0.0:3334:127.0.0.1:3334 pooltunnel@relay`, with the key copied to
     `C:\ProgramData\dogepow-tunnel` (SYSTEM and Administrators only).
   - **DogePowPool:** `bridge.py --bind 127.0.0.1 --port 3334 --solutions pool\logs\solutions.jsonl`,
     started after the Dogecoin node's service.

   Your normal account can then `Stop-Service DogePowPool` or restart either
   service without an admin prompt. Logs go to `pool\logs` (`DogePowPool.log`, `DogePowTunnel.log`,
   `solutions.jsonl`).

3. **Let the market read the solutions.** In the market's `.env`:
   `DOGEPOW_POOL_URL=stratum+tcp://pool.dpaymarket.xyz:3334` (shown on `/dogepow`) and
   `DOGEPOW_SOLUTIONS=<path to solutions.jsonl>`. The market offers each miner the solutions found for
   their wallet's address, checks each one again against the chain and the index, and builds the claim
   for their wallet to sign and pay (about 0.003 DOGE fee, plus 0.01 DOGE that stays theirs on the
   coin that receives the WORK).
   The bridge also rewrites `pool-stats.json` next to `solutions.jsonl` every 15 s (pool hashrate,
   miners and workers online, and per address its hashrate, workers, shares and solutions over the
   last day); `/dogepow` shows it as a pool page where anyone can look an address up. Set
   `DOGEPOW_POOL_STATS` in the market's `.env` only if the file is somewhere else.

## Testing without spending

Run the bridge with `--no-launch` (mainnet test mode: nothing it finds can be claimed), open the same tunnel by hand, and connect as a
miner from anywhere:

```powershell
python ..\bridge\bridge.py --conf <dogecoin.conf> --bind 127.0.0.1 --port 3334 --no-launch
ssh -i $HOME\.ssh\dogepow_tunnel -N -o ExitOnForwardFailure=yes -R 0.0.0.0:3334:127.0.0.1:3334 pooltunnel@<relay ip>
```

A `mining.subscribe` then `mining.authorize` with a Dogecoin address to `pool.doginals.store:3334`
(or `pool.dpaymarket.xyz:3334`) should answer with an extranonce and `true`. Also check the limits hold: `ssh … pooltunnel@relay id`
must print "This account is currently not available", and `-R 0.0.0.0:4444:…` must fail.
