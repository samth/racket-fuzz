/* SPDX-License-Identifier: (Apache-2.0 OR MIT) */

/* libFuzzer driver for Racket CS.

   Boots Racket CS once, loads "safe-eval.rkt", and calls one of its
   `fuzz-*` entry points on each input. An entry point returns 0 for
   every expected outcome, and for a bug either 1 or a description,
   which becomes a failed assertion here.

   Compile-time settings (all strings):
     FUZZ_ENTRY     entry point name, such as "fuzz-eval"
   and either
     FUZZ_EMBEDDED  defined: boot files and modules come from
                    "embed-data.S", and no files are needed at run time
   or
     FUZZ_MODULE    absolute path of "safe-eval.rkt"
     BOOT_DIR       directory holding petite.boot, scheme.boot, racket.boot
     COLLECTS_DIR   the "collects" directory
     CONFIG_DIR     the "etc" directory
   and optionally
     FUZZ_ADDON_DIR   the addon directory, so that Racket does not look
                    for the home directory

   For "fuzz-eval-interp", the driver forks before booting Racket. The child boots with
   PLT_LINKLET_COMPILE_QUICK set, so that `eval` uses Racket's
   interpreter, and runs "fuzz-eval-interp-child" on each input that
   the parent sends it through a pipe; the parent passes the child's
   reply to "fuzz-eval-interp" along with the input. Racket reads that
   variable only at startup, so the two modes need two processes. The
   fuzzer sees only the parent's coverage; a crash in the child is
   reported by the parent as a failed assertion, after the child's
   own report.

   With RACKET_COVERAGE_COUNTERS defined (and a Racket CS built with it
   and with PLT_CS_COVERAGE_COUNTERS set), Scheme code also reports
   coverage: the Chez Scheme counters are registered with libFuzzer
   like clang's inline 8-bit counters. Code that a fuzzed program
   compiles gets no counters, since counters placed by hashing the
   program's own code would reward new programs, not new behavior of
   Racket. */

#ifndef _GNU_SOURCE
# define _GNU_SOURCE /* for REG_RIP and dladdr */
#endif
#include <assert.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#ifdef __linux__
# include <sys/prctl.h>
#endif

#include "chezscheme.h"
#include "racketcs.h"

#ifndef __has_feature
# define __has_feature(x) 0
#endif
#if defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer)
# include <sanitizer/lsan_interface.h>
# define FUZZ_LSAN_DISABLE() __lsan_disable()
# define FUZZ_LSAN_ENABLE() __lsan_enable()
/* Racket CS caches converters for locale-sensitive string operations
   across inputs, referenced only from the Scheme heap, which
   LeakSanitizer does not scan */
const char *__lsan_default_suppressions(void) {
  return "leak:rktio_converter_open\n";
}
#else
# define FUZZ_LSAN_DISABLE() (void)0
# define FUZZ_LSAN_ENABLE() (void)0
#endif

#ifndef FUZZ_ENTRY
# define FUZZ_ENTRY "fuzz-eval"
#endif

static ptr entry_proc;

#ifdef FUZZ_EMBEDDED
extern char fuzz_petite_boot[], fuzz_petite_boot_end[];
extern char fuzz_scheme_boot[], fuzz_scheme_boot_end[];
extern char fuzz_racket_boot[], fuzz_racket_boot_end[];
extern char fuzz_modules[], fuzz_modules_end[];
#endif

/* Chez Scheme turns every memory fault into an "invalid memory
   reference" exception, and every exception that the harness counts
   as a bug ends in `report_bug` below, with no C stack trace of its
   own. For a fault in C code,
   the sanitizer's report and stack trace say much more, so send those
   faults to the handler that was in place before booting. A fault in
   Scheme code, which is outside any shared object or the executable,
   still goes to Chez Scheme, since the sanitizer cannot walk Scheme
   frames; "safe-eval.rkt" then prints the Racket context and describes
   the bug by where in Racket it happened. Racket does
   not rely on these signals in normal operation. */
static struct sigaction sanitizer_segv, sanitizer_bus, chez_segv, chez_bus;

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
# include <dlfcn.h>
# include <ucontext.h>

static int fault_in_c_code(void *data)
{
  ucontext_t *uc = (ucontext_t *)data;
  Dl_info info;
# if defined(__x86_64__)
  void *pc = (void *)uc->uc_mcontext.gregs[REG_RIP];
# else
  void *pc = (void *)uc->uc_mcontext.pc;
# endif
  return dladdr(pc, &info) != 0;
}

static void call_handler(struct sigaction *sa, int sig, siginfo_t *si, void *data)
{
  if (sa->sa_flags & SA_SIGINFO)
    sa->sa_sigaction(sig, si, data);
  else if ((sa->sa_handler != SIG_DFL) && (sa->sa_handler != SIG_IGN))
    sa->sa_handler(sig);
  else {
    /* returning re-runs the faulting instruction, now with the
       default action */
    signal(sig, SIG_DFL);
  }
}

static void handle_fault(int sig, siginfo_t *si, void *data)
{
  int is_segv = (sig == SIGSEGV);
  if (fault_in_c_code(data))
    call_handler(is_segv ? &sanitizer_segv : &sanitizer_bus, sig, si, data);
  else
    call_handler(is_segv ? &chez_segv : &chez_bus, sig, si, data);
}

static void split_fault_handlers(void)
{
  struct sigaction act;

  sigaction(SIGSEGV, NULL, &chez_segv);
  sigaction(SIGBUS, NULL, &chez_bus);

  act = chez_segv;
  act.sa_flags |= SA_SIGINFO | (sanitizer_segv.sa_flags & SA_ONSTACK);
  act.sa_sigaction = handle_fault;
  sigaction(SIGSEGV, &act, NULL);
  sigaction(SIGBUS, &act, NULL);
}
#else
static void split_fault_handlers(void) { }
#endif


#ifdef RACKET_COVERAGE_COUNTERS
void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop);
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end);

/* libFuzzer wants a PC table entry, a (PC, flags) pair, for each
   counter; the PCs only need to be distinct. */
static void register_scheme_counters(void)
{
  iptr len;
  uint8_t *counters = Scoverage_counters(&len);
  uintptr_t *pcs;
  iptr i;

  if (!counters) return;

  pcs = malloc(2 * len * sizeof(uintptr_t));
  for (i = 0; i < len; i++) {
    pcs[2 * i] = (uintptr_t)(counters + i);
    pcs[2 * i + 1] = 0;
  }

  __sanitizer_cov_8bit_counters_init(counters, counters + len);
  __sanitizer_cov_pcs_init(pcs, pcs + 2 * len);
}
#endif

static int initialized = 0;

/* For "fuzz-eval-interp": whether this is the child process, and the
   pipes to and from the other process */
static int use_child = 0, is_child = 0, to_other = -1, from_other = -1;

static void start_interp_child(void)
{
  int down[2], up[2];
  pid_t pid;

  if (pipe(down) || pipe(up)) abort();
  pid = fork();
  if (pid < 0) abort();
  if (pid == 0) {
    is_child = 1;
    close(down[1]);
    close(up[0]);
    from_other = down[0];
    to_other = up[1];
#ifdef __linux__
    /* don't outlive the fuzzer */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() == 1) _exit(0);
#endif
    setenv("PLT_LINKLET_COMPILE_QUICK", "1", 1);
  } else {
    /* a write to a dead child fails instead of killing the fuzzer */
    signal(SIGPIPE, SIG_IGN);
    close(down[0]);
    close(up[1]);
    to_other = down[1];
    from_other = up[0];
  }
}

/* Returns 0 at end of file */
static int read_all(int fd, void *buf, size_t len)
{
  char *p = buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return 0;
    p += n;
    len -= n;
  }
  return 1;
}

static int write_all(int fd, const void *buf, size_t len)
{
  const char *p = buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return 0;
    p += n;
    len -= n;
  }
  return 1;
}

/* A message is its length as a uint32_t, then its bytes */
static int send_message(const void *data, uint32_t len)
{
  return write_all(to_other, &len, sizeof(len)) && write_all(to_other, data, len);
}

/* Returns a bytevector, or 0 at end of file */
static ptr receive_message(void)
{
  uint32_t len;
  ptr bstr;
  if (!read_all(from_other, &len, sizeof(len))) return 0;
  bstr = Smake_bytevector(len, 0);
  if (!read_all(from_other, Sbytevector_data(bstr), len)) return 0;
  return bstr;
}

/* The child's loop, which never returns */
static void serve_interp_child(void)
{
  while (1) {
    ptr bstr = receive_message(), r;
    if (!bstr) _exit(0);
    r = Scar(racket_apply(entry_proc, Scons(bstr, Snil)));
    if (!Sbytevectorp(r)) abort();
    if (!send_message(Sbytevector_data(r), Sbytevector_length(r))) _exit(0);
  }
}

/* An error while booting or loading the harness ends the process with
   `exit`, often with status 0, which would look like a passing run. */
static void check_initialized(void)
{
  /* not a property: Racket failed to boot or to load the harness */
  if (!initialized) {
    fprintf(stderr, "racket-fuzz: initialization failed\n");
    abort();
  }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  racket_boot_arguments_t ba;

  atexit(check_initialized);

  use_child = !strcmp(FUZZ_ENTRY, "fuzz-eval-interp");
  if (use_child) start_interp_child();

  memset(&ba, 0, sizeof(ba));
#ifdef FUZZ_EMBEDDED
  ba.boot1_data = fuzz_petite_boot;
  ba.boot1_len = fuzz_petite_boot_end - fuzz_petite_boot;
  ba.boot2_data = fuzz_scheme_boot;
  ba.boot2_len = fuzz_scheme_boot_end - fuzz_scheme_boot;
  ba.boot3_data = fuzz_racket_boot;
  ba.boot3_len = fuzz_racket_boot_end - fuzz_racket_boot;
  ba.collects_dir = "";
  ba.config_dir = NULL;
#else
  ba.boot1_path = BOOT_DIR "/petite.boot";
  ba.boot2_path = BOOT_DIR "/scheme.boot";
  ba.boot3_path = BOOT_DIR "/racket.boot";
  /* A list of paths, each ending in NUL, with an extra NUL at the end;
     `parse_coldirs` in "boot.c" reads past a single NUL. */
  ba.collects_dir = COLLECTS_DIR "\0";
  ba.config_dir = CONFIG_DIR;
#endif
  ba.exec_file = "racket-fuzz";
  ba.exit_after = 0;
#ifdef FUZZ_ADDON_DIR
  /* Naming the addon directory keeps Racket from finding it through
     the home directory, which looks in "/etc/passwd" when HOME is not
     set; "-n" is what a NULL `argv` would mean */
  {
    static char *args[] = { "-A", FUZZ_ADDON_DIR, "-n", NULL };
    ba.argc = 3;
    ba.argv = args;
  }
#endif

  /* Racket keeps what it allocates while booting until the process
     exits, often referenced only from the Scheme heap, which
     LeakSanitizer does not scan; so don't report those as leaks.
     Leaks from running an input are still reported. */
  FUZZ_LSAN_DISABLE();

  sigaction(SIGSEGV, NULL, &sanitizer_segv);
  sigaction(SIGBUS, NULL, &sanitizer_bus);

  racket_boot(&ba);

  split_fault_handlers();

#ifdef RACKET_COVERAGE_COUNTERS
  register_scheme_counters();
#endif

#ifdef FUZZ_EMBEDDED
  racket_embedded_load_bytes(fuzz_modules, fuzz_modules_end - fuzz_modules, 0);
#endif

  {
#ifdef FUZZ_EMBEDDED
    /* "embed-modules.rkt" declares the module as 'fuzz:safe-eval */
    ptr mod_path = Scons(Sstring_to_symbol("quote"),
                         Scons(Sstring_to_symbol("fuzz:safe-eval"), Snil));
#else
    ptr mod_path = Scons(Sstring_to_symbol("file"),
                         Scons(Sstring(FUZZ_MODULE), Snil));
#endif
    const char *entry = FUZZ_ENTRY;
    ptr vals;
    if (is_child) entry = FUZZ_ENTRY "-child";
    vals = racket_dynamic_require(mod_path, Sstring_to_symbol(entry));
    entry_proc = Scar(vals);
    Slock_object(entry_proc);
  }

  FUZZ_LSAN_ENABLE();

  initialized = 1;

  if (is_child) serve_interp_child();

  return 0;
}

/* Reports a bug found by "safe-eval.rkt" as a failed assertion, which
   prints the description and aborts. A fuzzing service groups crashes
   by an assertion's message, so bugs with different descriptions are
   reported separately, although they all end here. */
static void report_bug(const char *what)
{
  __assert_fail(what, "safe-eval.rkt", 0, FUZZ_ENTRY);
}

static void check_result(ptr vals)
{
  ptr r;

  if (!Spairp(vals))
    report_bug("no result");
  r = Scar(vals);
  if (Sstringp(r)) {
    char buf[256];
    iptr i, len = Sstring_length(r);
    if (len > (iptr)sizeof(buf) - 1)
      len = sizeof(buf) - 1;
    for (i = 0; i < len; i++) {
      string_char c = Sstring_ref(r, i);
      buf[i] = ((c >= 32) && (c < 127)) ? (char)c : '?';
    }
    buf[len] = 0;
    report_bug(buf);
  } else if (!Sfixnump(r) || (Sfixnum_value(r) != 0)) {
    static const char *properties[] = {
      NULL,
      "print round trip failed",
      "exact number round trip failed",
      "inexact number round trip failed",
      "regexp-match and regexp-match-positions disagree",
      "fasl round trip failed",
      "fasl->s-exp raised a value that is not exn:fail",
      "heap check failed",
      "compiled and interpreted evaluation disagree",
      "compiled evaluation under a compiler variant disagrees"
    };
    iptr n = Sfixnump(r) ? Sfixnum_value(r) : 0;
    if ((n > 0) && (n < (iptr)(sizeof(properties) / sizeof(properties[0]))))
      report_bug(properties[n]);
    else
      report_bug("wrong result");
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ptr bstr = Smake_bytevector(size, 0);

  memcpy(Sbytevector_data(bstr), data, size);
  if (use_child) {
    ptr interp;
    if (!send_message(data, size) || !(interp = receive_message()))
      report_bug("interpreted evaluation crashed");
    check_result(racket_apply(entry_proc, Scons(bstr, Scons(interp, Snil))));
  } else
    check_result(racket_apply(entry_proc, Scons(bstr, Snil)));

  return 0;
}
