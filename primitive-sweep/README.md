# Primitive sweep

Calls every non-unsafe procedure exported by Racket CS's primitive
modules (`#%kernel`, `#%paramz`, `#%flfxnum`, `#%extfl`, `#%network`,
`#%place`, `#%futures`, `#%foreign`, `#%linklet`, and the
expander's `#%runtime`, `#%core`, ...) with many kinds of values, for every
arity up to 4, and records crashes rather than ordinary contract errors.

Not part of the fuzz targets; `info.rkt` omits this directory from compilation.

## Files

- `worker.rkt`: enumerates targets, generates argument tuples, and runs each
  call in a fresh thread under a fresh custodian (512 MB limit, 1 s timeout),
  with output to nowhere and input from an empty port. It prints `P`/`C`
  progress lines and `R` lines for suspicious results: `invalid memory
  reference` exceptions, non-exception raises, and (pass 2) errors blamed on a
  different procedure name. It exits after a timeout because a timed-out call
  may still be running uninterruptibly.
- `prelude.rktl`, `pool.rktl`: helper definitions and the base value pool
  (numbers at fixnum/bignum/flonum edges, strings and bytes with odd
  contents, uninterned symbols, improper lists, chaperones and impersonators
  whose wrappers raise or return the wrong thing, applicable structs, custom
  ports that raise, evts, threads, custodians, parameters, ...).
- `derived.rktl`: values made by calling primitives (as `((P 'mod 'name) arg ...)`),
  generated with `worker.rkt derive` and filtered by hand.
- `sweep.py`: runs `worker.rkt run` in 4 shards (`unshare -n`, 3 GB address
  space limit, temp cwd), restarts a shard after a crash or hang, and writes
  `crashes.jsonl` and `reports.jsonl`.
- `derive.py`: restartable driver for `worker.rkt derive` and `MODE=probe`.
- `summarize.py`: groups `reports.jsonl` entries.

Skipped: `exit`, process/file deletion and renaming, `subprocess`,
`load-extension`, `read-accept-compiled`, names starting with `unsafe`, and
FFI operations that are unsafe by design (`ptr-ref`, `memcpy`, `ffi2-free`, ...).
`#%terminal` is skipped because its exports are not meant to be safe when
misused (it is protected, so untrusted code cannot reach it).

## Running

```
racket worker.rkt list > targets.txt
# pass 1: all pairs (or 12k random pairs) and 3000 random triples/quads per arity
RACKET=racket ./sweep.py targets.txt res-p1
# pass 2: find up to 6 successful tuples per primitive and arity, then replace
# one argument (and random pairs of arguments) with every pool value
MODE=probe python3 derive.py racket targets.txt succ.rktd   # writes succ.rktd.body
PASS=2 SUCC=$PWD/succ.rktd.body RACKET=racket ./sweep.py targets.txt res-p2
python3 summarize.py res-p2/reports.jsonl
```

To see a call: `racket worker.rkt show '#%kernel' hash-iterate-next 8262`
(with `PASS=2 SUCC=...` for pass-2 indices) or
`racket worker.rkt showc NAME i j ...` for pool indices.

Both passes together take under an hour on 4 cores.

## Seeds for OSS-Fuzz

`make-seeds.rkt` turns the successful calls found by `MODE=probe` into
"../prim-calls.txt", one program per primitive (only primitives and values
that the fuzz evaluator can reach with its weak code inspector and libraries),
which `make-corpus.rkt` adds to the eval corpus, and it can write the
reachable primitive names as dictionary entries:

```
racket make-seeds.rkt succ.rktd.body ../prim-calls.txt names.dict
```
