#include <stdint.h>
#include <stdio.h>
#include <signal.h>
#include <unistd.h>

#ifndef DOMINATOR_NUM
#define DOMINATOR_NUM 1
#endif

const uint64_t __dominator_num = DOMINATOR_NUM;
uint64_t __dominator_counts[DOMINATOR_NUM];
unsigned char __dominator_seen[DOMINATOR_NUM];

/*
 * Prevent recursive crash-handler execution.
 * sig_atomic_t is used because this variable is accessed from a signal handler.
 */
static volatile sig_atomic_t __dominator_in_crash_handler = 0;

/*
 * Fatal SIGSEGV can itself be caused by stack exhaustion.  In that case a
 * normal signal handler may not have enough stack space to run, so reserve
 * a separate signal stack for the crash handler.
 */
#define DOMINATOR_ALTSTACK_SIZE (64u * 1024u)
static unsigned char __dominator_altstack[DOMINATOR_ALTSTACK_SIZE];


/*
 * Convert uint64_t to decimal without printf/snprintf.
 *
 * The crash handler should avoid stdio because functions such as fprintf()
 * are not async-signal-safe and can deadlock if the crash happened while
 * libc stdio state was locked.
 */
static size_t __dominator_u64_to_dec(char *dst, uint64_t value)
{
    char tmp[32];
    size_t n = 0;
    size_t out = 0;

    do {
        tmp[n++] = (char)('0' + (value % 10));
        value /= 10;
    } while (value != 0);

    while (n > 0) {
        dst[out++] = tmp[--n];
    }

    return out;
}


/*
 * Crash-only minimal dump.
 *
 * Keep this handler deliberately small:
 *   1. Count dominators already seen.
 *   2. Emit only "DOM_COVERED=<N>\n" using write(2).
 *   3. Re-raise the same signal so the process still terminates as a crash.
 */
static void __dominator_crash_handler(int sig)
{
    static const char prefix[] = "DOM_COVERED=";
    char buf[64];
    size_t pos = 0;
    uint64_t covered = 0;

    if (__dominator_in_crash_handler) {
        _exit(128 + sig);
    }
    __dominator_in_crash_handler = 1;

    for (uint64_t i = 0; i < __dominator_num; ++i) {
        if (__dominator_seen[i] != 0) {
            covered++;
        }
    }

    for (size_t i = 0; i < sizeof(prefix) - 1; ++i) {
        buf[pos++] = prefix[i];
    }

    pos += __dominator_u64_to_dec(buf + pos, covered);
    buf[pos++] = '\n';

    /*
     * Ignore write errors here.  There is nothing safer/useful to do in the
     * middle of a fatal-signal handler.
     */
    (void)write(STDERR_FILENO, buf, pos);

    /*
     * The handler is installed with SA_RESETHAND, so the disposition for
     * this signal is already SIG_DFL now.  Re-send the same signal to keep
     * the original crash semantics (e.g. subprocess returncode remains
     * signal-based instead of becoming a normal exit code).
     *
     * The signal is normally blocked while its handler runs.  kill() makes
     * it pending; after this handler returns, it is delivered with SIG_DFL.
     */
    if (kill(getpid(), sig) != 0) {
        _exit(128 + sig);
    }
}


/*
 * Install handlers before main().
 *
 * These are the common fatal signals relevant to native-program crashes.
 * SIGTERM/SIGINT are intentionally not included because they are ordinary
 * external termination requests rather than program crashes.
 */
__attribute__((constructor))
static void __dominator_install_crash_handlers(void)
{
    const int crash_signals[] = {
        SIGSEGV,
        SIGABRT,
        SIGBUS,
        SIGILL,
        SIGFPE
    };

    stack_t ss;
    struct sigaction sa;

    /*
     * Use an alternate stack so the handler can still run when SIGSEGV was
     * caused by stack exhaustion.
     */
    ss.ss_sp = __dominator_altstack;
    ss.ss_size = sizeof(__dominator_altstack);
    ss.ss_flags = 0;
    (void)sigaltstack(&ss, NULL);

    sa.sa_handler = __dominator_crash_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESETHAND | SA_ONSTACK;

    for (size_t i = 0;
         i < sizeof(crash_signals) / sizeof(crash_signals[0]);
         ++i) {
        (void)sigaction(crash_signals[i], &sa, NULL);
    }
}


/*
 * Normal-exit dump.
 *
 * This is the original behavior: on a normal process exit, print the full
 * per-dominator summary plus DOM_TOTAL / DOM_COVERED / DOM_EXEC_TOTAL.
 */
__attribute__((destructor))
static void __dominator_dump(void)
{
    uint64_t total = __dominator_num;
    uint64_t covered = 0;
    uint64_t exec_total = 0;

    fprintf(stderr, "=== dominator coverage summary ===\n");

    for (uint64_t i = 0; i < total; ++i) {
        uint64_t count = __dominator_counts[i];
        unsigned seen = (__dominator_seen[i] != 0);

        if (seen) {
            covered++;
        }
        exec_total += count;

        fprintf(stderr,
                "DOM_ID=%llu EXEC=%llu SEEN=%u\n",
                (unsigned long long)i,
                (unsigned long long)count,
                seen);
    }

    fprintf(stderr, "DOM_TOTAL=%llu\n", (unsigned long long)total);
    fprintf(stderr, "DOM_COVERED=%llu\n", (unsigned long long)covered);
    fprintf(stderr, "DOM_EXEC_TOTAL=%llu\n", (unsigned long long)exec_total);
}
