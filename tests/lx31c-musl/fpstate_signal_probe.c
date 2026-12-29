#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/futex.h>

static volatile sig_atomic_t got_sig = 0;
static volatile sig_atomic_t got_si_code = 0;

static void sigusr1_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)uctx;
    if (info) {
        got_si_code = info->si_code;
    }
    /* Clobber xmm0..xmm7 and MXCSR inside handler to prove rt_sigreturn restores them. */
    uint8_t zeros[16];
    memset(zeros, 0xAA, sizeof(zeros));
    uint32_t new_mxcsr = 0x1F80;
    __asm__ volatile(
        "movdqu (%0), %%xmm0\n\t"
        "movdqu (%0), %%xmm1\n\t"
        "movdqu (%0), %%xmm2\n\t"
        "movdqu (%0), %%xmm3\n\t"
        "movdqu (%0), %%xmm4\n\t"
        "movdqu (%0), %%xmm5\n\t"
        "movdqu (%0), %%xmm6\n\t"
        "movdqu (%0), %%xmm7\n\t"
        "ldmxcsr (%1)\n\t"
        :
        : "r"(zeros), "r"(&new_mxcsr)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "memory"
    );
    if (uc && uc->uc_mcontext.fpregs) {
        got_sig = 2; /* fpstate pointer populated */
    } else {
        got_sig = 1;
    }
}

static int test_fpstate_signal_roundtrip(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    uint8_t pat[8][16];
    uint8_t after[8][16];
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 16; j++) {
            pat[i][j] = (uint8_t)(0x10 * (i + 1) + j);
        }
    }
    uint32_t mxcsr_before = 0x1FA0; /* default + PE sticky flag */
    uint32_t mxcsr_after = 0;

    __asm__ volatile(
        "movdqu 0(%0), %%xmm0\n\t"
        "movdqu 16(%0), %%xmm1\n\t"
        "movdqu 32(%0), %%xmm2\n\t"
        "movdqu 48(%0), %%xmm3\n\t"
        "movdqu 64(%0), %%xmm4\n\t"
        "movdqu 80(%0), %%xmm5\n\t"
        "movdqu 96(%0), %%xmm6\n\t"
        "movdqu 112(%0), %%xmm7\n\t"
        "ldmxcsr (%1)\n\t"
        :
        : "r"(pat), "r"(&mxcsr_before)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "memory"
    );

    if (kill(getpid(), SIGUSR1) != 0) {
        perror("kill");
        return 1;
    }

    __asm__ volatile(
        "movdqu %%xmm0, 0(%0)\n\t"
        "movdqu %%xmm1, 16(%0)\n\t"
        "movdqu %%xmm2, 32(%0)\n\t"
        "movdqu %%xmm3, 48(%0)\n\t"
        "movdqu %%xmm4, 64(%0)\n\t"
        "movdqu %%xmm5, 80(%0)\n\t"
        "movdqu %%xmm6, 96(%0)\n\t"
        "movdqu %%xmm7, 112(%0)\n\t"
        "stmxcsr (%1)\n\t"
        :
        : "r"(after), "r"(&mxcsr_after)
        : "memory"
    );

    if (got_sig != 2) {
        fprintf(stderr, "FAIL: expected fpstate pointer populated (got_sig=%d)\n", (int)got_sig);
        return 1;
    }
    if (memcmp(pat, after, sizeof(pat)) != 0) {
        fprintf(stderr, "FAIL: xmm0..xmm7 mismatch after rt_sigreturn\n");
        return 1;
    }
    if ((mxcsr_after & 0xFFFFu) != (mxcsr_before & 0xFFFFu)) {
        fprintf(stderr, "FAIL: mxcsr mismatch before=0x%x after=0x%x\n", mxcsr_before, mxcsr_after);
        return 1;
    }
    puts("lx31c-probe: fpstate SIGUSR1 round-trip OK");
    return 0;
}

static int test_timerfd(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    if (fd < 0) {
        perror("timerfd_create");
        return 1;
    }
    struct itimerspec spec;
    memset(&spec, 0, sizeof(spec));
    spec.it_value.tv_nsec = 15000000; /* 15 ms */
    if (timerfd_settime(fd, 0, &spec, NULL) != 0) {
        perror("timerfd_settime");
        close(fd);
        return 1;
    }
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int rc = poll(&pfd, 1, 2000);
    if (rc <= 0 || !(pfd.revents & POLLIN)) {
        fprintf(stderr, "FAIL: timerfd poll rc=%d revents=0x%x\n", rc, pfd.revents);
        close(fd);
        return 1;
    }
    uint64_t count = 0;
    if (read(fd, &count, sizeof(count)) != sizeof(count) || count < 1) {
        fprintf(stderr, "FAIL: timerfd read count=%llu errno=%d\n", (unsigned long long)count, errno);
        close(fd);
        return 1;
    }
    close(fd);
    puts("lx31c-probe: timerfd OK");
    return 0;
}

static int test_shared_anon_futex_fork(void) {
    uint32_t *word = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (word == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    *word = 0;
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        /* Child waits on shared anon futex until parent sets *word = 1 and wakes it. */
        while (__atomic_load_n(word, __ATOMIC_ACQUIRE) == 0) {
            long r = syscall(SYS_futex, word, FUTEX_WAIT, 0, NULL, NULL, 0);
            if (r != 0 && errno != EAGAIN && errno != EINTR) {
                _exit(2);
            }
        }
        _exit(0);
    }
    usleep(10000);
    __atomic_store_n(word, 1, __ATOMIC_RELEASE);
    long woken = syscall(SYS_futex, word, FUTEX_WAKE, 1, NULL, NULL, 0);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child exit status=0x%x woken=%ld\n", status, woken);
        return 1;
    }
    munmap(word, 4096);
    puts("lx31c-probe: shared_anon futex fork OK");
    return 0;
}

static int test_tkill_raise(void) {
    got_sig = 0;
    got_si_code = 0;
    if (syscall(SYS_tkill, (long)syscall(SYS_gettid), SIGUSR1) != 0) {
        perror("tkill SIGUSR1");
        return 1;
    }
    if (got_sig != 2 || got_si_code != SI_TKILL) {
        fprintf(
            stderr,
            "FAIL: tkill SIGUSR1 got_sig=%d got_si_code=%d (expected 2, %d)\n",
            (int)got_sig,
            (int)got_si_code,
            SI_TKILL
        );
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork for tkill SIGABRT");
        return 1;
    }
    if (pid == 0) {
        signal(SIGABRT, SIG_DFL);
        syscall(SYS_tkill, (long)syscall(SYS_gettid), SIGABRT);
        _exit(99);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT) {
        fprintf(stderr, "FAIL: tkill SIGABRT child status=0x%x\n", status);
        return 1;
    }
    puts("lx31c-probe: tkill raise/abort OK");
    return 0;
}

int main(void) {
    if (test_fpstate_signal_roundtrip() != 0) return 1;
    if (test_timerfd() != 0) return 1;
    if (test_shared_anon_futex_fork() != 0) return 1;
    if (test_tkill_raise() != 0) return 1;
    puts("LX31C_FPSTATE_PROBE_OK");
    return 0;
}
