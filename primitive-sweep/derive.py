#!/usr/bin/env python3
# Restartable driver for `worker.rkt derive`: skips a primitive that hangs or crashes the process.
import subprocess, sys, os, time, resource, select
R, tg, out = sys.argv[1], sys.argv[2], sys.argv[3]
def lim():
    resource.setrlimit(resource.RLIMIT_AS, (6*1024**3,)*2); os.setsid()
start = int(os.environ.get('DSTART','0'))
open(out + ".body", "a").close()
while True:
    env = dict(os.environ, START=str(start))
    p = subprocess.Popen(["unshare", "-n", R, os.path.abspath("worker.rkt"), os.environ.get("MODE","derive"), os.path.abspath(tg), os.path.abspath(out + ".body")],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         cwd=os.environ.get("DCWD", "/tmp"), env=env, preexec_fn=lim, text=True)
    last, t, done = start, time.time(), False
    while True:
        r, _, _ = select.select([p.stdout], [], [], 1)
        if r:
            line = p.stdout.readline()
            if not line: break
            t = time.time()
            if line.startswith("P "): last = int(line.split()[1])
            if line.startswith("ALLDONE"): done = True
        elif time.time() - t > 90:
            os.killpg(p.pid, 9); print("HANG at", last, flush=True); break
    p.wait()
    if done: break
    print("restart after", last, "rc", p.returncode, flush=True)
    start = last + 1
if os.environ.get("MODE","derive") == "derive":
    body = open(out + ".body").read()
    open(out, "w").write("(define derived-pool (pool\n" + body + "))\n")
