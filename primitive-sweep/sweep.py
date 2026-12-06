#!/usr/bin/env python3
"""Primitive sweep orchestrator: runs worker.rkt shards in sandboxed subprocesses,
restarts after crashes/hangs, and records them in results/."""
import os, sys, subprocess, threading, time, resource, json, signal, tempfile, shutil

RACKET = os.environ.get("RACKET", "racket")
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "worker.rkt")
NSHARDS = int(os.environ.get("NSHARDS", "4"))
HANG = float(os.environ.get("HANG", "30"))
MEM = int(os.environ.get("MEMGB", "3")) * 1024**3
OUT = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "results")

def limits():
    if MEM > 0:  # MEMGB=0 for ASan builds, which reserve huge shadow mappings
        resource.setrlimit(resource.RLIMIT_AS, (MEM, MEM))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (4000, 4000))
    os.setsid()

def run_shard(idx, listfile, log):
    prim, combo = 0, 0
    tcount = {}
    ccount = {}
    cwd = tempfile.mkdtemp(prefix=f"sweep{idx}-")
    while True:
        errf = open(os.path.join(OUT, f"stderr{idx}.txt"), "w+")
        cmd = ["unshare", "-n", RACKET, WORKER, "run", listfile, str(prim), str(combo)]
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errf,
                             cwd=cwd, preexec_fn=limits, text=True, errors="replace")
        last = {"t": time.time(), "P": (prim, None), "C": None, "done": False}
        def reader():
            for line in p.stdout:
                last["t"] = time.time()
                if line.startswith("P "):
                    parts = line.split()
                    last["P"] = (int(parts[1]), parts[2] + " " + parts[3]); last["C"] = None
                elif line.startswith("C "):
                    last["C"] = int(line.split()[1])
                elif line.startswith("R "):
                    log.write(json.dumps({"shard": idx, "prim": last["P"][1], "line": line.rstrip("\n")}) + "\n"); log.flush()
                elif line.startswith("D "):
                    last["P"] = (int(line.split()[1]) + 1, None); last["C"] = None
                elif line.startswith("ALLDONE"):
                    last["done"] = True
        th = threading.Thread(target=reader, daemon=True); th.start()
        kind = None
        while True:
            try:
                rc = p.wait(timeout=1)
                th.join(5)
                break
            except subprocess.TimeoutExpired:
                if time.time() - last["t"] > HANG:
                    os.killpg(p.pid, signal.SIGKILL); p.wait(); th.join(5); kind = "hang"; rc = None
                    break
        if last["done"]:
            print(f"shard {idx} done", flush=True); return
        errf.seek(0); err = errf.read()[-3000:]
        pi, pname = last["P"]
        c = last["C"]
        if rc == 99:
            # timeout: worker exits on purpose; skip rest of prim after too many
            tcount[pname] = tcount.get(pname, 0) + 1
            if tcount[pname] > 10:
                prim, combo = pi + 1, 0
            else:
                prim, combo = pi, c + 1
            continue
        rec = {"shard": idx, "kind": kind or "exit", "rc": rc, "prim": pname, "prim_index": pi,
               "combo": c, "stderr": err}
        with open(os.path.join(OUT, "crashes.jsonl"), "a") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"shard {idx} CRASH {rec['kind']} rc={rc} {pname} combo={c}: {err.strip()[-200:]!r}", flush=True)
        ccount[pname] = ccount.get(pname, 0) + 1
        if c is None or ccount[pname] >= 8:
            prim, combo = pi + 1, 0
        else:
            prim, combo = pi, c + 1
        # clean temp cwd between restarts
        shutil.rmtree(cwd, ignore_errors=True); os.makedirs(cwd, exist_ok=True)

def main():
    os.makedirs(OUT, exist_ok=True)
    tg = [l for l in open(sys.argv[1]) if l.strip()]
    threads = []
    log = open(os.path.join(OUT, "reports.jsonl"), "a")
    for i in range(NSHARDS):
        lf = os.path.join(OUT, f"shard{i}.txt")
        with open(lf, "w") as f:
            f.writelines(tg[i::NSHARDS])
        t = threading.Thread(target=run_shard, args=(i, lf, log)); t.start(); threads.append(t)
    for t in threads: t.join()

if __name__ == "__main__":
    main()
