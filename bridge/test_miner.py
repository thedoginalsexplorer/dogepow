"""CPU stratum miner for testing the bridge: speaks the same stratum v1 a Bitaxe does, including
version rolling, and checks every share it sends against the reference code."""
import json, os, socket, struct, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference"))
import dogepow as d

host, port, address, seconds = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
password = sys.argv[5] if len(sys.argv) > 5 else "x"
s = socket.create_connection((host, port)); f = s.makefile("rwb")
def call(i, m, p): f.write((json.dumps({"id": i, "method": m, "params": p}) + "\n").encode()); f.flush()
call(1, "mining.configure", [["version-rolling"], {"version-rolling.mask": "ffffffff", "version-rolling.min-bit-count": 2}])
call(2, "mining.subscribe", ["test-miner/0.1"])
call(3, "mining.suggest_difficulty", [0.00002])
call(4, "mining.authorize", [address + ".cpu", password])
en1 = en2size = job = None; diff = 1; mask = 0; sent = acc = rej = 0; nid = 10
s.settimeout(0.05); end = time.time() + seconds; en2n = 0
def handle(msg):
    global en1, en2size, job, diff, mask, acc, rej
    if msg.get("id") == 1: mask = int(msg["result"].get("version-rolling.mask", "0"), 16)
    elif msg.get("id") == 2: en1, en2size = bytes.fromhex(msg["result"][1]), msg["result"][2]
    elif msg.get("id") == 4 and msg.get("result") is not True: sys.exit(f"authorize refused: {msg}")
    elif msg.get("method") == "mining.set_difficulty": diff = msg["params"][0]
    elif msg.get("method") == "mining.notify": job = msg["params"]
    elif isinstance(msg.get("id"), int) and msg["id"] >= 10:
        if msg.get("result") is True: acc += 1
        else: rej += 1; print("rejected:", msg.get("error"))
buf = b""
while time.time() < end:
    try:
        chunk = s.recv(65536)
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.strip(): handle(json.loads(line))
    except socket.timeout: pass
    if not job or en1 is None: continue
    jid, prev_sw, c1, c2, branches, ver, nbits, ntime, _ = job
    prev = b"".join(bytes.fromhex(prev_sw)[i:i+4][::-1] for i in range(0, 32, 4))
    en2n += 1; en2 = en2n.to_bytes(en2size, "little")
    root = d.sha256d(bytes.fromhex(c1) + en1 + en2 + bytes.fromhex(c2))
    vbits = (en2n * 0x2000) & mask
    version = (int(ver, 16) & ~mask) | vbits
    share_target = int(d.DIFF1_TARGET / diff)
    base = struct.pack("<I", version) + prev + root + struct.pack("<II", int(ntime, 16), int(nbits, 16))
    for nonce in range(200000):
        hdr = base + struct.pack("<I", nonce)
        if d.work_hash(hdr) <= share_target:
            nid += 1; sent += 1
            call(nid, "mining.submit", [address + ".cpu", jid, en2.hex(), ntime, f"{nonce:08x}", f"{vbits:08x}"])
print(json.dumps({"sent": sent, "accepted": acc, "rejected": rej, "share_difficulty": diff, "version_mask": f"{mask:08x}"}))
