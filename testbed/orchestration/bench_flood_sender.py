# Isolated --internal Docker network, about one minute, no testbed containers. Result: docs/dataset-documentation/flood-intensity.md
# Same loop as testbed/attackers/attack.py flood("udp"): scapy send() then sleep(1/rate). Idle vs host CPU load, interleaved.
import subprocess, sys, multiprocessing as mp, json, time
INNER = r'''
import time, random, sys, json
from scapy.all import IP, UDP, Raw, send
rng = random.Random(17); tgt = sys.argv[1]; send(IP(dst=tgt)/UDP(sport=5555,dport=9999)/Raw(b"x"*64), verbose=0)
print("ready", flush=True)
for line in sys.stdin:
    n = 0; cost = 0.0; slp = 0.0; t0 = time.time()
    while time.time() - t0 < 4:
        p = IP(dst=tgt)/UDP(sport=rng.randint(1024,65535),dport=9999)/Raw(rng.randbytes(64))
        a = time.perf_counter(); send(p, verbose=0); b = time.perf_counter(); time.sleep(0.01); c = time.perf_counter()
        n += 1; cost += b - a; slp += c - b
    print(json.dumps({"pps": round(n/4,1), "send_ms": round(1000*cost/n,1), "sleep_ms": round(1000*slp/n,1)}), flush=True)
'''
def burn(stop):
    while not stop.is_set():
        for _ in range(200000): pass
def sh(*a): return subprocess.run(["wsl","-d","Ubuntu","-u","root","--",*a], capture_output=True, text=True)
if __name__ == "__main__":
    sh("docker","network","create","--internal","--subnet","10.99.7.0/24","floodab")
    p = subprocess.Popen(["wsl","-d","Ubuntu","-u","root","--","docker","run","--rm","-i","--name","floodab","--network","floodab","--cap-add","NET_RAW","--entrypoint","python","iotv2-attacker-01:latest","-u","-c",INNER,"10.99.7.1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "ready"
        for rep in range(3):
            for load in ((0,2,8),(8,0,2),(2,8,0))[rep]:
                stop = mp.Event(); ws = [mp.Process(target=burn, args=(stop,), daemon=True) for _ in range(load)]
                [w.start() for w in ws]; time.sleep(.7 if load else .3)
                p.stdin.write("go\n"); p.stdin.flush(); r = json.loads(p.stdout.readline())
                stop.set(); [w.join() for w in ws]; print("load", load, r, flush=True)
    finally:
        p.stdin.close(); p.wait(20); print(sh("docker","network","rm","floodab").stdout.strip(), "network removed")
