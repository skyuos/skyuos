/*
 * LX31-runtime-python-node: freestanding static x86-64 C runtime smoke suite for SkyuOS.
 *
 * Exercises the newly wired Python 3.12 / Node.js 22 startup syscalls, lazy 512 MiB
 * PROT_NONE | MAP_NORESERVE reservations + mprotect + MADV_DONTNEED, rseq registration
 * & inheritance, poll/ppoll over pipes & eventfds, sigaltstack, getrusage, and 4 of the
 * 5 runtime domains (files, processes, threads, timers) inside real QEMU cvm-hv +
 * p0-kernel + agent-kernel (the 5th domain, live TCP/UDP sockets, is tested on the host
 * in crates/linux-abi/tests/lx31_runtime_smoke.rs because it02_runner.rs does not yet
 * attach virtio-net-pci).
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
typedef int i32;
typedef short i16;
typedef u64 size_t;
typedef i64 ssize_t;

#define NULL ((void *)0)

/* How many vCPUs the guest has. */
#ifndef CPUS
#define CPUS 1
#endif

/* ---- Linux x86-64 syscall numbers ---- */
#define SYS_READ              0
#define SYS_WRITE             1
#define SYS_CLOSE             3
#define SYS_POLL              7
#define SYS_MMAP              9
#define SYS_MPROTECT          10
#define SYS_MUNMAP            11
#define SYS_IOCTL             16
#define SYS_ACCESS            21
#define SYS_SCHED_YIELD       24
#define SYS_MADVISE           28
#define SYS_NANOSLEEP         35
#define SYS_RT_SIGACTION      13
#define SYS_RT_SIGPROCMASK    14
#define SYS_RT_SIGRETURN      15
#define SYS_FORK              57
#define SYS_WAIT4             61
#define SYS_KILL              62
#define SYS_FCNTL             72
#define SYS_GETCWD            79
#define SYS_CHDIR             80
#define SYS_RMDIR             84
#define SYS_READLINK          89
#define SYS_GETRUSAGE         98
#define SYS_CAPGET            125
#define SYS_SIGALTSTACK       131
#define SYS_PRCTL             157
#define SYS_GETTID            186
#define SYS_FUTEX             202
#define SYS_SCHED_GETAFFINITY 204
#define SYS_CLOCK_GETTIME     228
#define SYS_EXIT_GROUP        231
#define SYS_OPENAT            257
#define SYS_MKDIRAT           258
#define SYS_NEWFSTATAT        262
#define SYS_UNLINKAT          263
#define SYS_READLINKAT        267
#define SYS_FACCESSAT         269
#define SYS_PPOLL             271
#define SYS_EVENTFD2          290
#define SYS_PIPE2             293
#define SYS_RSEQ              334
#define SYS_CLONE3            435
#define SYS_FACCESSAT2        439

/* ---- Constants ---- */
#define AT_FDCWD            (-100)
#define AT_EMPTY_PATH       0x1000
#define AT_EACCESS          0x200
#define O_RDONLY            0
#define O_WRONLY            1
#define O_RDWR              2
#define O_CREAT             0100
#define O_TRUNC             01000
#define O_NONBLOCK          04000
#define O_DIRECTORY         0200000
#define FD_CLOEXEC          1
#define F_GETFD             1
#define F_GETFL             3

#define PROT_NONE           0x0
#define PROT_READ           0x1
#define PROT_WRITE          0x2
#define MAP_PRIVATE         0x02
#define MAP_ANONYMOUS       0x20
#define MAP_DENYWRITE       0x0800
#define MAP_NORESERVE       0x4000
#define MAP_POPULATE        0x8000
#define MAP_STACK           0x20000

#define MADV_NORMAL         0
#define MADV_RANDOM         1
#define MADV_SEQUENTIAL     2
#define MADV_WILLNEED       3
#define MADV_DONTNEED       4
#define MADV_FREE           8

#define TCGETS              0x5401
#define TIOCGWINSZ          0x5413
#define FIONBIO             0x5421
#define FIONCLEX            0x5450
#define FIOCLEX             0x5451

#define F_OK                0
#define X_OK                1
#define W_OK                2
#define R_OK                4

#define CAP_V3              0x20080522

#define PR_GET_DUMPABLE     3
#define PR_SET_DUMPABLE     4
#define PR_SET_NAME         15
#define PR_GET_NAME         16
#define PR_SET_NO_NEW_PRIVS 38
#define PR_GET_NO_NEW_PRIVS 39
#define PR_SET_VMA          0x53564d41
#define PR_SET_VMA_ANON_NAME 0

#define SS_ONSTACK          1
#define SS_DISABLE          2
#define SIGUSR1             10
#define SIG_SETMASK         2
#define SA_RESTORER         0x04000000UL
#define SA_ONSTACK          0x08000000UL

#define RUSAGE_SELF         0
#define RUSAGE_CHILDREN     (-1)
#define RUSAGE_THREAD       1

#define POLLIN              0x0001
#define POLLOUT             0x0004
#define POLLNVAL            0x0020

#define CLOCK_MONOTONIC     1

#define CLONE_VM            0x00000100UL
#define CLONE_FILES         0x00000400UL
#define CLONE_SIGHAND       0x00000800UL
#define CLONE_THREAD        0x00010000UL
#define CLONE_CHILD_SETTID  0x01000000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL

#define FUTEX_WAIT          0
#define FUTEX_WAKE          1
#define FUTEX_PRIVATE_FLAG  128

#define RSEQ_FLAG_UNREGISTER 1
#define RSEQ_SIG             0x53053053U

#define EPERM               1
#define ENOENT              2
#define EINTR               4
#define EINVAL              22
#define ENOTTY              25
#define EROFS               30
#define ENOTDIR             20
#define ENOMEM              12
#define ERANGE              34
#define EAGAIN              11

#define S_IFMT              0170000U
#define S_IFREG             0100000U
#define S_IFDIR             0040000U

struct sigaction_abi {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct pollfd {
    i32 fd;
    i16 events;
    i16 revents;
};

struct stack_t_abi {
    u64 ss_sp;
    i32 ss_flags;
    i32 pad;
    u64 ss_size;
};

struct cap_header {
    u32 version;
    i32 pid;
};

struct cap_data {
    u32 effective;
    u32 permitted;
    u32 inheritable;
};

struct clone_args {
    u64 flags;
    u64 pidfd;
    u64 child_tid;
    u64 parent_tid;
    u64 exit_signal;
    u64 stack;
    u64 stack_size;
    u64 tls;
    u64 set_tid;
    u64 set_tid_size;
    u64 cgroup;
};

struct rseq_abi {
    u32 cpu_id_start;
    u32 cpu_id;
    u64 rseq_cs;
    u32 flags;
    u32 pad[3];
} __attribute__((aligned(32)));

struct stat_abi {
    u64 st_dev;
    u64 st_ino;
    u64 st_nlink;
    u32 st_mode;
    u32 st_uid;
    u32 st_gid;
    u32 __pad0;
    u64 st_rdev;
    i64 st_size;
    i64 st_blksize;
    i64 st_blocks;
    i64 st_atim_sec;
    i64 st_atim_nsec;
    i64 st_mtim_sec;
    i64 st_mtim_nsec;
    i64 st_ctim_sec;
    i64 st_ctim_nsec;
    i64 __reserved[3];
};

static inline i64 sys6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8 __asm__("r8") = a4;
    register u64 r9 __asm__("r9") = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static inline i64 sys0(u64 nr) { return sys6(nr, 0, 0, 0, 0, 0, 0); }
static inline i64 sys1(u64 nr, u64 a0) { return sys6(nr, a0, 0, 0, 0, 0, 0); }
static inline i64 sys2(u64 nr, u64 a0, u64 a1) { return sys6(nr, a0, a1, 0, 0, 0, 0); }
static inline i64 sys3(u64 nr, u64 a0, u64 a1, u64 a2) { return sys6(nr, a0, a1, a2, 0, 0, 0); }
static inline i64 sys4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    return sys6(nr, a0, a1, a2, a3, 0, 0);
}
static inline i64 sys5(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4) {
    return sys6(nr, a0, a1, a2, a3, a4, 0);
}

static size_t slen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}

static int seq(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static void write_all(const char *s) {
    (void)sys3(SYS_WRITE, 1, (u64)s, slen(s));
}

static void write_u64(u64 v) {
    char buf[24];
    size_t n = 0;
    if (v == 0) {
        buf[n++] = '0';
    } else {
        while (v > 0) {
            buf[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    char out[24];
    for (size_t i = 0; i < n; i++) out[i] = buf[n - 1 - i];
    (void)sys3(SYS_WRITE, 1, (u64)out, n);
}

static int g_passed = 0;
static int g_total = 0;

static void report_case(const char *name, int ok, const char *detail) {
    g_total++;
    write_all("LX31_CASE ");
    write_all(name);
    if (ok) {
        g_passed++;
        write_all(": TPASS\n");
    } else {
        write_all(": TFAIL (");
        write_all(detail ? detail : "error");
        write_all(")\n");
    }
}

/* ---- Case 1: Lazy 512 MiB PROT_NONE | MAP_NORESERVE + mprotect + MADV_DONTNEED ---- */
static void case_vm_prot_none_512m_and_madvise(void) {
    const u64 HUGE = 512UL * 1024UL * 1024UL;
    i64 addr = sys6(SYS_MMAP, 0, HUGE, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, (u64)-1, 0);
    if (addr < 0) {
        report_case("vm_prot_none_512m_and_madvise", 0, "512M PROT_NONE mmap failed");
        return;
    }
    u64 sub = (u64)addr + 4096UL;
    if (sys3(SYS_MPROTECT, sub, 8192UL, PROT_READ | PROT_WRITE) != 0) {
        (void)sys2(SYS_MUNMAP, (u64)addr, HUGE);
        report_case("vm_prot_none_512m_and_madvise", 0, "mprotect RW failed");
        return;
    }
    volatile u64 *p = (volatile u64 *)sub;
    p[0] = 0xDEADBEEF12345678UL;
    p[512] = 0xCAFEBABE87654321UL;
    if (p[0] != 0xDEADBEEF12345678UL || p[512] != 0xCAFEBABE87654321UL) {
        (void)sys2(SYS_MUNMAP, (u64)addr, HUGE);
        report_case("vm_prot_none_512m_and_madvise", 0, "RW verify failed");
        return;
    }
    if (sys3(SYS_MADVISE, sub, 8192UL, MADV_DONTNEED) != 0) {
        (void)sys2(SYS_MUNMAP, (u64)addr, HUGE);
        report_case("vm_prot_none_512m_and_madvise", 0, "MADV_DONTNEED failed");
        return;
    }
    if (p[0] != 0 || p[512] != 0) {
        (void)sys2(SYS_MUNMAP, (u64)addr, HUGE);
        report_case("vm_prot_none_512m_and_madvise", 0, "DONTNEED did not zero");
        return;
    }
    if (sys3(SYS_MADVISE, sub, 4096UL, MADV_NORMAL) != 0 ||
        sys3(SYS_MADVISE, sub, 4096UL, MADV_FREE) != 0 ||
        sys3(SYS_MADVISE, sub, 4096UL, 999) != -EINVAL ||
        sys3(SYS_MADVISE, 0x20000000UL, 4096UL, MADV_NORMAL) != -ENOMEM) {
        (void)sys2(SYS_MUNMAP, (u64)addr, HUGE);
        report_case("vm_prot_none_512m_and_madvise", 0, "madvise hints/EINVAL/ENOMEM failed");
        return;
    }
    if (sys2(SYS_MUNMAP, (u64)addr, HUGE) != 0) {
        report_case("vm_prot_none_512m_and_madvise", 0, "munmap 512M failed");
        return;
    }
    /* Verify MAP_STACK | MAP_POPULATE flags are accepted. */
    i64 stk = sys6(SYS_MMAP, 0, 8192UL, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK | MAP_POPULATE, (u64)-1, 0);
    if (stk < 0) {
        report_case("vm_prot_none_512m_and_madvise", 0, "MAP_STACK mmap failed");
        return;
    }
    *(volatile u64 *)(u64)stk = 0x55AAUL;
    (void)sys2(SYS_MUNMAP, (u64)stk, 8192UL);
    /* Verify MAP_DENYWRITE is accepted on file-backed mmap. */
    i64 ifd = sys4(SYS_OPENAT, (u64)AT_FDCWD, (u64)"/init", O_RDONLY, 0);
    if (ifd >= 0) {
        i64 fm = sys6(SYS_MMAP, 0, 4096UL, PROT_READ, MAP_PRIVATE | MAP_DENYWRITE, (u64)ifd, 0);
        (void)sys1(SYS_CLOSE, (u64)ifd);
        if (fm < 0) {
            report_case("vm_prot_none_512m_and_madvise", 0, "MAP_DENYWRITE file mmap failed");
            return;
        }
        (void)sys2(SYS_MUNMAP, (u64)fm, 4096UL);
    }
    report_case("vm_prot_none_512m_and_madvise", 1, NULL);
}

/* ---- Case 2: getcwd, chdir, newfstatat, access/faccessat/faccessat2, dirfd, pseudo cwd ---- */
static void case_fs_cwd_chdir_newfstatat_access(void) {
    char buf[128];
    i64 n = sys2(SYS_GETCWD, (u64)buf, sizeof(buf));
    if (n != 2 || !seq(buf, "/")) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "initial getcwd != /");
        return;
    }
    if (sys2(SYS_GETCWD, (u64)buf, 0) != -ERANGE ||
        sys2(SYS_GETCWD, (u64)buf, 1) != -ERANGE) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "getcwd ERANGE");
        return;
    }
    if (sys3(SYS_MKDIRAT, (u64)AT_FDCWD, (u64)"/lx31dir", 0755) != 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "mkdirat /lx31dir");
        return;
    }
    /* Open directory fd with O_DIRECTORY and verify *at + AT_EMPTY_PATH -> S_IFDIR. */
    i64 dfd = sys4(SYS_OPENAT, (u64)AT_FDCWD, (u64)"/lx31dir", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "openat O_DIRECTORY");
        return;
    }
    struct stat_abi st;
    if (sys4(SYS_NEWFSTATAT, (u64)dfd, (u64)"", (u64)&st, AT_EMPTY_PATH) != 0 ||
        (st.st_mode & S_IFMT) != S_IFDIR ||
        sys4(SYS_FACCESSAT2, (u64)dfd, (u64)"", F_OK, AT_EMPTY_PATH) != 0) {
        (void)sys1(SYS_CLOSE, (u64)dfd);
        report_case("fs_cwd_chdir_newfstatat_access", 0, "dirfd AT_EMPTY_PATH");
        return;
    }
    (void)sys1(SYS_CLOSE, (u64)dfd);

    if (sys1(SYS_CHDIR, (u64)"/lx31dir") != 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "chdir /lx31dir");
        return;
    }
    n = sys2(SYS_GETCWD, (u64)buf, sizeof(buf));
    if (n != 9 || !seq(buf, "/lx31dir")) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "getcwd /lx31dir");
        return;
    }
    /* Verify per-process cwd isolation across fork. */
    i64 fpid = sys0(SYS_FORK);
    if (fpid == 0) {
        (void)sys1(SYS_CHDIR, (u64)"/");
        (void)sys1(SYS_EXIT_GROUP, 0);
    }
    i32 fws = 0;
    if (fpid > 0) (void)sys4(SYS_WAIT4, (u64)fpid, (u64)&fws, 0, 0);
    n = sys2(SYS_GETCWD, (u64)buf, sizeof(buf));
    if (n != 9 || !seq(buf, "/lx31dir")) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "fork child modified parent cwd");
        return;
    }
    i64 fd = sys4(SYS_OPENAT, (u64)AT_FDCWD, (u64)"hello.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "openat relative");
        return;
    }
    (void)sys3(SYS_WRITE, (u64)fd, (u64)"lx31!", 5);
    (void)sys1(SYS_CLOSE, (u64)fd);

    if (sys1(SYS_CHDIR, (u64)"hello.txt") != -ENOTDIR) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "chdir file != ENOTDIR");
        return;
    }
    if (sys4(SYS_NEWFSTATAT, (u64)AT_FDCWD, (u64)"hello.txt", (u64)&st, 0) != 0 ||
        (st.st_mode & S_IFMT) != S_IFREG || st.st_size != 5) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "newfstatat relative");
        return;
    }
    if (sys4(SYS_NEWFSTATAT, (u64)AT_FDCWD, (u64)"/dev/null", (u64)&st, 0) != 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "newfstatat /dev/null");
        return;
    }
    if (sys2(SYS_ACCESS, (u64)"hello.txt", R_OK | W_OK) != 0 ||
        sys3(SYS_FACCESSAT, (u64)AT_FDCWD, (u64)"/lx31dir/hello.txt", F_OK) != 0 ||
        sys4(SYS_FACCESSAT2, (u64)AT_FDCWD, (u64)"hello.txt", R_OK, AT_EACCESS) != 0 ||
        sys2(SYS_ACCESS, (u64)"hello.txt", X_OK) == 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "access/faccessat check");
        return;
    }
    if (sys4(SYS_NEWFSTATAT, (u64)AT_FDCWD, (u64)"/dev/null/", (u64)&st, 0) != -ENOTDIR) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "/dev/null/ != ENOTDIR");
        return;
    }
    if (sys1(SYS_CHDIR, (u64)"/dev") != 0 ||
        sys3(SYS_UNLINKAT, (u64)AT_FDCWD, (u64)"hello.txt", 0) != -ENOENT ||
        sys1(SYS_CHDIR, (u64)"/proc") != 0 ||
        sys3(SYS_UNLINKAT, (u64)AT_FDCWD, (u64)"hello.txt", 0) != -ENOENT ||
        sys3(SYS_MKDIRAT, (u64)AT_FDCWD, (u64)"badsub", 0755) != -EROFS ||
        sys2(82, (u64)"/lx31dir/hello.txt", (u64)"g") != -ENOENT ||
        sys4(SYS_NEWFSTATAT, (u64)AT_FDCWD, (u64)"self/exe", (u64)&st, 0) != 0 ||
        sys4(SYS_NEWFSTATAT, (u64)AT_FDCWD, (u64)"../lx31dir/hello.txt", (u64)&st, 0) != 0 ||
        sys1(SYS_CHDIR, (u64)"/lx31dir") != 0 ||
        sys3(SYS_UNLINKAT, (u64)AT_FDCWD, (u64)"hello.txt", 0) != 0 ||
        sys1(SYS_CHDIR, (u64)"/lx31dir/..") != 0 ||
        sys1(SYS_RMDIR, (u64)"/lx31dir") != 0) {
        report_case("fs_cwd_chdir_newfstatat_access", 0, "pseudo cwd no-leak/cleanup failed");
        return;
    }
    n = sys2(SYS_GETCWD, (u64)buf, sizeof(buf));
    report_case("fs_cwd_chdir_newfstatat_access", n == 2 && seq(buf, "/"), "final getcwd != /");
}

/* ---- Case 3: readlink / readlinkat ---- */
static void case_fs_readlink_pseudo_and_reg(void) {
    char buf[128];
    i64 n = sys3(SYS_READLINK, (u64)"/proc/self/exe", (u64)buf, sizeof(buf));
    if (n <= 0 || buf[0] != '/') {
        report_case("fs_readlink_pseudo_and_reg", 0, "readlink /proc/self/exe");
        return;
    }
    i64 n2 = sys4(SYS_READLINKAT, (u64)AT_FDCWD, (u64)"/proc/self/fd/1", (u64)buf, sizeof(buf));
    if (n2 <= 0) {
        report_case("fs_readlink_pseudo_and_reg", 0, "readlinkat /proc/self/fd/1");
        return;
    }
    /* Regular file must return EINVAL. */
    i64 r = sys3(SYS_READLINK, (u64)"/init", (u64)buf, sizeof(buf));
    if (r != -EINVAL) {
        report_case("fs_readlink_pseudo_and_reg", 0, "readlink regular != EINVAL");
        return;
    }
    /* Zero buffer length must return EINVAL. */
    if (sys3(SYS_READLINK, (u64)"/proc/self/exe", (u64)buf, 0) != -EINVAL) {
        report_case("fs_readlink_pseudo_and_reg", 0, "readlink len=0 != EINVAL");
        return;
    }
    report_case("fs_readlink_pseudo_and_reg", 1, NULL);
}

/* ---- Case 4: ioctl, capget, prctl, sched_getaffinity, sched_yield, getrusage ---- */
static void case_startup_ioctl_capget_prctl_aff(void) {
    int pfd[2];
    if (sys2(SYS_PIPE2, (u64)pfd, 0) != 0) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "pipe2 failed");
        return;
    }
    char ws[8];
    if (sys3(SYS_IOCTL, (u64)pfd[0], TCGETS, (u64)ws) != -ENOTTY ||
        sys3(SYS_IOCTL, (u64)pfd[0], TIOCGWINSZ, (u64)ws) != -ENOTTY) {
        (void)sys1(SYS_CLOSE, (u64)pfd[0]);
        (void)sys1(SYS_CLOSE, (u64)pfd[1]);
        report_case("startup_ioctl_capget_prctl_aff", 0, "ioctl ENOTTY");
        return;
    }
    i32 one = 1, zero = 0;
    if (sys3(SYS_IOCTL, (u64)pfd[0], FIOCLEX, 0) != 0 ||
        (sys3(SYS_FCNTL, (u64)pfd[0], F_GETFD, 0) & FD_CLOEXEC) == 0 ||
        sys3(SYS_IOCTL, (u64)pfd[0], FIONCLEX, 0) != 0 ||
        (sys3(SYS_FCNTL, (u64)pfd[0], F_GETFD, 0) & FD_CLOEXEC) != 0 ||
        sys3(SYS_IOCTL, (u64)pfd[0], FIONBIO, (u64)&one) != 0 ||
        (sys3(SYS_FCNTL, (u64)pfd[0], F_GETFL, 0) & O_NONBLOCK) == 0 ||
        sys3(SYS_IOCTL, (u64)pfd[0], FIONBIO, (u64)&zero) != 0) {
        (void)sys1(SYS_CLOSE, (u64)pfd[0]);
        (void)sys1(SYS_CLOSE, (u64)pfd[1]);
        report_case("startup_ioctl_capget_prctl_aff", 0, "ioctl fd flags");
        return;
    }
    (void)sys1(SYS_CLOSE, (u64)pfd[0]);
    (void)sys1(SYS_CLOSE, (u64)pfd[1]);

    struct cap_header hdr = { CAP_V3, 0 };
    struct cap_data data[2] = { { 1, 2, 3 }, { 4, 5, 6 } };
    if (sys2(SYS_CAPGET, (u64)&hdr, (u64)data) != 0 ||
        data[0].effective != 0 || data[1].permitted != 0) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "capget v3");
        return;
    }
    hdr.version = 0x12345678U;
    if (sys2(SYS_CAPGET, (u64)&hdr, 0) != -EINVAL || hdr.version != CAP_V3) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "capget bad version");
        return;
    }

    char comm[16];
    if (sys5(SYS_PRCTL, PR_SET_NAME, (u64)"lx31-smoke", 0, 0, 0) != 0 ||
        sys5(SYS_PRCTL, PR_GET_NAME, (u64)comm, 0, 0, 0) != 0 ||
        !seq(comm, "lx31-smoke") ||
        sys5(SYS_PRCTL, PR_GET_DUMPABLE, 0, 0, 0, 0) != 1 ||
        sys5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        sys5(SYS_PRCTL, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        sys5(SYS_PRCTL, PR_SET_VMA, PR_SET_VMA_ANON_NAME, 0, 0, 0) != 0) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "prctl failed");
        return;
    }

    u64 mask = 0;
    if (sys3(SYS_SCHED_GETAFFINITY, 0, sizeof(mask), (u64)&mask) != 8 || mask != (1UL << CPUS) - 1) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "sched_getaffinity");
        return;
    }
    if (sys0(SYS_SCHED_YIELD) != 0) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "sched_yield");
        return;
    }
    i64 rusage[18];
    if (sys2(SYS_GETRUSAGE, RUSAGE_SELF, (u64)rusage) != 0 ||
        rusage[0] < 0 || rusage[1] < 0 || rusage[1] >= 1000000 ||
        sys2(SYS_GETRUSAGE, RUSAGE_THREAD, (u64)rusage) != 0 ||
        sys2(SYS_GETRUSAGE, RUSAGE_CHILDREN, (u64)rusage) != 0 ||
        sys2(SYS_GETRUSAGE, 99, (u64)rusage) != -EINVAL) {
        report_case("startup_ioctl_capget_prctl_aff", 0, "getrusage");
        return;
    }
    report_case("startup_ioctl_capget_prctl_aff", 1, NULL);
}

/* ---- Case 5: fork + clone3 thread + futex + rseq ---- */
static u8 g_thread_stack[8192] __attribute__((aligned(16)));
static volatile i32 g_child_tid_word = 0;
static volatile i32 g_thread_done = 0;

static i64 raw_clone3_thread(struct clone_args *args) {
    i64 ret;
    __asm__ volatile(
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "movl $1, %[done]\n\t"
        "xor %%rdi, %%rdi\n\t"
        "mov $60, %%rax\n\t"
        "syscall\n\t"
        "1:\n\t"
        : "=a"(ret), [done] "=m"(g_thread_done)
        : "a"((u64)SYS_CLONE3), "D"((u64)args), "S"((u64)sizeof(*args))
        : "rcx", "r11", "memory");
    return ret;
}

static void case_proc_threads_futex_rseq(void) {
    struct rseq_abi rs;
    for (size_t i = 0; i < sizeof(rs); i++) ((u8 *)&rs)[i] = 0;
    rs.cpu_id_start = 99;
    rs.cpu_id = 99;

    if (sys4(SYS_RSEQ, (u64)&rs, sizeof(rs), 0, RSEQ_SIG) != 0 ||
        rs.cpu_id >= CPUS || rs.cpu_id_start >= CPUS) {
        report_case("proc_threads_futex_rseq", 0, "rseq register failed");
        return;
    }
    i64 pid = sys0(SYS_FORK);
    if (pid < 0) {
        report_case("proc_threads_futex_rseq", 0, "fork failed");
        return;
    }
    if (pid == 0) {
        /* Child must have inherited rseq registration and be able to unregister it. */
        i64 u = sys4(SYS_RSEQ, (u64)&rs, sizeof(rs), RSEQ_FLAG_UNREGISTER, RSEQ_SIG);
        (void)sys1(SYS_EXIT_GROUP, u == 0 ? 7 : 9);
    }
    i32 ws = 0;
    if (sys4(SYS_WAIT4, (u64)pid, (u64)&ws, 0, 0) != pid || ((ws >> 8) & 0xFF) != 7) {
        report_case("proc_threads_futex_rseq", 0, "fork rseq inherit failed");
        return;
    }
    /* Verify malformed rseq_cs triggers SIGSEGV on signal delivery in a forked child. */
    i64 apid = sys0(SYS_FORK);
    if (apid == 0) {
        rs.rseq_cs = 0x12345679UL; /* unaligned */
        (void)sys2(SYS_KILL, (u64)sys0(SYS_GETTID), SIGUSR1);
        (void)sys1(SYS_EXIT_GROUP, 3);
    }
    ws = 0;
    if (apid > 0) (void)sys4(SYS_WAIT4, (u64)apid, (u64)&ws, 0, 0);
    if ((ws & 0x7F) != 11) {
        report_case("proc_threads_futex_rseq", 0, "rseq abort != SIGSEGV");
        return;
    }
    if (sys4(SYS_RSEQ, (u64)&rs, sizeof(rs), RSEQ_FLAG_UNREGISTER, RSEQ_SIG) != 0) {
        report_case("proc_threads_futex_rseq", 0, "rseq unregister failed");
        return;
    }

    g_child_tid_word = 0;
    g_thread_done = 0;
    struct clone_args cargs;
    for (size_t i = 0; i < sizeof(cargs); i++) ((u8 *)&cargs)[i] = 0;
    cargs.flags = CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                  CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    cargs.child_tid = (u64)&g_child_tid_word;
    cargs.stack = (u64)g_thread_stack;
    cargs.stack_size = sizeof(g_thread_stack);
    i64 tid = raw_clone3_thread(&cargs);
    if (tid <= 0) {
        report_case("proc_threads_futex_rseq", 0, "clone3 failed");
        return;
    }
    i32 cur = g_child_tid_word;
    if (cur != 0) {
        struct timespec ts = { 1, 0 };
        (void)sys6(SYS_FUTEX, (u64)&g_child_tid_word, FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                   (u64)cur, (u64)&ts, 0, 0);
    }
    int ok = (g_thread_done == 1 && g_child_tid_word == 0);
    report_case("proc_threads_futex_rseq", ok, "thread/futex cleartid");
}

/* ---- Case 6: sigaltstack + SA_ONSTACK + ppoll sigmask + timers ---- */
static u8 g_altstack[8192] __attribute__((aligned(16)));
static volatile i32 g_onstack_ok = 0;
static volatile i32 g_onstack_eperm_ok = 0;

__attribute__((naked))
static void sig_restorer(void) {
    __asm__ volatile(
        "mov $15, %rax\n\t"
        "syscall\n\t"
        "ud2\n\t");
}

static void onstack_handler(int sig) {
    u64 rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    u64 base = (u64)g_altstack;
    if (sig == SIGUSR1 && rsp >= base && rsp < base + sizeof(g_altstack)) {
        g_onstack_ok = 1;
    }
    struct stack_t_abi q;
    if (sys2(SYS_SIGALTSTACK, 0, (u64)&q) == 0 && (q.ss_flags & SS_ONSTACK) != 0) {
        struct stack_t_abi dis = { 0, SS_DISABLE, 0, 0 };
        if (sys2(SYS_SIGALTSTACK, (u64)&dis, 0) == -EPERM) {
            g_onstack_eperm_ok = 1;
        }
    }
}

static void case_sig_altstack_and_timers(void) {
    struct stack_t_abi old_ss, new_ss;
    if (sys2(SYS_SIGALTSTACK, 0, (u64)&old_ss) != 0 || (old_ss.ss_flags & SS_DISABLE) == 0) {
        report_case("sig_altstack_and_timers", 0, "initial sigaltstack");
        return;
    }
    new_ss.ss_sp = (u64)g_altstack;
    new_ss.ss_flags = 0;
    new_ss.pad = 0;
    new_ss.ss_size = 512;
    if (sys2(SYS_SIGALTSTACK, (u64)&new_ss, 0) != -ENOMEM) {
        report_case("sig_altstack_and_timers", 0, "sigaltstack ENOMEM");
        return;
    }
    new_ss.ss_size = sizeof(g_altstack);
    if (sys2(SYS_SIGALTSTACK, (u64)&new_ss, (u64)&old_ss) != 0) {
        report_case("sig_altstack_and_timers", 0, "sigaltstack install");
        return;
    }
    /* Install SA_ONSTACK SIGUSR1 handler, block SIGUSR1, raise it, wake immediately via ppoll. */
    g_onstack_ok = 0;
    g_onstack_eperm_ok = 0;
    struct sigaction_abi sa = { (u64)onstack_handler, SA_ONSTACK | SA_RESTORER, (u64)sig_restorer, 0 };
    if (sys4(SYS_RT_SIGACTION, SIGUSR1, (u64)&sa, 0, 8) != 0) {
        report_case("sig_altstack_and_timers", 0, "rt_sigaction");
        return;
    }
    u64 blk_mask = 1UL << (SIGUSR1 - 1);
    u64 empty_mask = 0;
    u64 after_mask = 0;
    int pfd[2];
    if (sys2(SYS_PIPE2, (u64)pfd, 0) != 0) {
        report_case("sig_altstack_and_timers", 0, "pipe2");
        return;
    }
    (void)sys4(SYS_RT_SIGPROCMASK, SIG_SETMASK, (u64)&blk_mask, 0, 8);
    (void)sys2(SYS_KILL, (u64)sys0(SYS_GETTID), SIGUSR1);
    struct pollfd wait_fd = { pfd[0], POLLIN, 0 };
    i64 pr = sys5(SYS_PPOLL, (u64)&wait_fd, 1, 0, (u64)&empty_mask, 8);
    (void)sys4(SYS_RT_SIGPROCMASK, SIG_SETMASK, 0, (u64)&after_mask, 8);
    (void)sys1(SYS_CLOSE, (u64)pfd[0]);
    (void)sys1(SYS_CLOSE, (u64)pfd[1]);
    if (pr != -EINTR || !g_onstack_ok || !g_onstack_eperm_ok || after_mask != blk_mask) {
        report_case("sig_altstack_and_timers", 0, "ppoll/SA_ONSTACK/mask restore");
        return;
    }
    (void)sys4(SYS_RT_SIGPROCMASK, SIG_SETMASK, (u64)&empty_mask, 0, 8);
    new_ss.ss_sp = 0;
    new_ss.ss_flags = SS_DISABLE;
    new_ss.ss_size = 0;
    if (sys2(SYS_SIGALTSTACK, (u64)&new_ss, 0) != 0) {
        report_case("sig_altstack_and_timers", 0, "sigaltstack disable");
        return;
    }

    struct timespec t0, t1, req = { 0, 2000000 }; /* 2 ms */
    if (sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)&t0) != 0 ||
        sys2(SYS_NANOSLEEP, (u64)&req, 0) != 0 ||
        sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)&t1) != 0) {
        report_case("sig_altstack_and_timers", 0, "clock/nanosleep");
        return;
    }
    i64 elapsed = (t1.tv_sec - t0.tv_sec) * 1000000000L + (t1.tv_nsec - t0.tv_nsec);
    report_case("sig_altstack_and_timers", elapsed >= 0, "monotonic backwards");
}

/* ---- Case 7: poll / ppoll over pipe & eventfd ---- */
static void case_ipc_poll_and_ppoll(void) {
    int pfd[2];
    if (sys2(SYS_PIPE2, (u64)pfd, 0) != 0) {
        report_case("ipc_poll_and_ppoll", 0, "pipe2 failed");
        return;
    }
    i64 efd = sys2(SYS_EVENTFD2, 0, 0);
    if (efd < 0) {
        (void)sys1(SYS_CLOSE, (u64)pfd[0]);
        (void)sys1(SYS_CLOSE, (u64)pfd[1]);
        report_case("ipc_poll_and_ppoll", 0, "eventfd2 failed");
        return;
    }
    struct pollfd fds[3];
    fds[0].fd = pfd[0]; fds[0].events = POLLIN; fds[0].revents = 0;
    fds[1].fd = -1;     fds[1].events = POLLIN; fds[1].revents = 0x77;
    fds[2].fd = 999;    fds[2].events = POLLIN; fds[2].revents = 0;
    if (sys3(SYS_POLL, (u64)fds, 3, 0) != 1 ||
        fds[0].fd != pfd[0] || fds[0].events != POLLIN ||
        fds[1].fd != -1 || fds[1].events != POLLIN || fds[1].revents != 0 ||
        fds[2].fd != 999 || (fds[2].revents & POLLNVAL) == 0) {
        (void)sys1(SYS_CLOSE, (u64)pfd[0]);
        (void)sys1(SYS_CLOSE, (u64)pfd[1]);
        (void)sys1(SYS_CLOSE, (u64)efd);
        report_case("ipc_poll_and_ppoll", 0, "poll POLLNVAL/skip/no-clobber");
        return;
    }
    /* Timeout = 2 ms on empty pipe & eventfd via ppoll. */
    fds[1].fd = (i32)efd; fds[1].events = POLLIN; fds[1].revents = 0;
    struct timespec tmo = { 0, 2000000 };
    if (sys5(SYS_PPOLL, (u64)fds, 2, (u64)&tmo, 0, 8) != 0) {
        (void)sys1(SYS_CLOSE, (u64)pfd[0]);
        (void)sys1(SYS_CLOSE, (u64)pfd[1]);
        (void)sys1(SYS_CLOSE, (u64)efd);
        report_case("ipc_poll_and_ppoll", 0, "ppoll timeout != 0");
        return;
    }
    /* Signal eventfd + write pipe byte and confirm immediate poll readiness. */
    u64 one = 1;
    (void)sys3(SYS_WRITE, (u64)efd, (u64)&one, sizeof(one));
    char ch = 'x';
    (void)sys3(SYS_WRITE, (u64)pfd[1], (u64)&ch, 1);
    if (sys3(SYS_POLL, (u64)fds, 2, 0) != 2 ||
        (fds[0].revents & POLLIN) == 0 || (fds[1].revents & POLLIN) == 0) {
        (void)sys1(SYS_CLOSE, (u64)pfd[0]);
        (void)sys1(SYS_CLOSE, (u64)pfd[1]);
        (void)sys1(SYS_CLOSE, (u64)efd);
        report_case("ipc_poll_and_ppoll", 0, "poll ready != 2");
        return;
    }
    /* Blocking poll woken by forked child writing after sleep. */
    (void)sys3(SYS_READ, (u64)pfd[0], (u64)&ch, 1);
    i64 cpid = sys0(SYS_FORK);
    if (cpid == 0) {
        struct timespec s = { 0, 2000000 };
        (void)sys2(SYS_NANOSLEEP, (u64)&s, 0);
        char b = 'Z';
        (void)sys3(SYS_WRITE, (u64)pfd[1], (u64)&b, 1);
        (void)sys1(SYS_EXIT_GROUP, 0);
    }
    struct pollfd wait_fd = { pfd[0], POLLIN, 0 };
    i64 pr = sys3(SYS_POLL, (u64)&wait_fd, 1, 500);
    i32 ws = 0;
    if (cpid > 0) (void)sys4(SYS_WAIT4, (u64)cpid, (u64)&ws, 0, 0);
    (void)sys1(SYS_CLOSE, (u64)pfd[0]);
    (void)sys1(SYS_CLOSE, (u64)pfd[1]);
    (void)sys1(SYS_CLOSE, (u64)efd);
    report_case("ipc_poll_and_ppoll", pr == 1 && (wait_fd.revents & POLLIN) != 0,
                "blocking poll wake");
}

__attribute__((section(".text._start"), naked))
void _start(void) {
    __asm__ volatile(
        "and $-16, %rsp\n\t"
        "call lx31_main\n\t"
        "mov %rax, %rdi\n\t"
        "mov $231, %rax\n\t"
        "syscall\n\t"
        "ud2\n\t");
}

/* ---- Case 8: flags that user code can set with popf ---- */
/* Sets a bit of RFLAGS, runs for a while without a system call, and touches new memory. */
static void run_with_flag(u64 flag, volatile u8 *page) {
    u64 n = 100000000;
    __asm__ volatile(
        "lea -128(%%rsp), %%rsp\n\t"
        "pushfq\n\t"
        "or %[flag], (%%rsp)\n\t"
        "popfq\n\t"
        "1:\n\t"
        "dec %[n]\n\t"
        "jnz 1b\n\t"
        "movb $1, (%[page])\n\t"
        "lea 128(%%rsp), %%rsp\n\t"
        : [n] "+r"(n)
        : [flag] "r"(flag), [page] "r"(page)
        : "cc", "memory");
    (void)sys0(SYS_GETTID);
    __asm__ volatile(
        "lea -128(%%rsp), %%rsp\n\t"
        "pushfq\n\t"
        "and %[mask], (%%rsp)\n\t"
        "popfq\n\t"
        "lea 128(%%rsp), %%rsp\n\t"
        :
        : [mask] "r"(~flag)
        : "cc", "memory");
}

static void case_user_flags(void) {
    const u64 nt = 1UL << 14, ac = 1UL << 18;
    u8 *pages = (u8 *)sys6(SYS_MMAP, 0, 2 * 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, (u64)-1, 0);
    if ((i64)pages < 0) {
        report_case("user_flags", 0, "mmap");
        return;
    }
    /* The kernel ends this program if it can't go on. */
    run_with_flag(ac, pages);
    run_with_flag(nt, pages + 4096);
    report_case("user_flags", pages[0] == 1 && pages[4096] == 1, "pages");
}

/* ---- Case 9: more output than the console ring holds ---- */
static void case_console_output_larger_than_its_ring(void) {
    static char lines[131072];
    for (size_t i = 0; i < sizeof(lines); i++) {
        lines[i] = (i % 128 == 127) ? '\n' : '.';
    }
    size_t done = 0;
    while (done < sizeof(lines)) {
        i64 n = sys3(SYS_WRITE, 1, (u64)(lines + done), sizeof(lines) - done);
        if (n <= 0) {
            report_case("console_output_larger_than_its_ring", 0, "write");
            return;
        }
        done += (size_t)n;
    }
    report_case("console_output_larger_than_its_ring", 1, 0);
}

int lx31_main(void) {
    case_vm_prot_none_512m_and_madvise();
    case_fs_cwd_chdir_newfstatat_access();
    case_fs_readlink_pseudo_and_reg();
    case_startup_ioctl_capget_prctl_aff();
    case_proc_threads_futex_rseq();
    case_sig_altstack_and_timers();
    case_ipc_poll_and_ppoll();
    case_user_flags();
    case_console_output_larger_than_its_ring();

    write_all("LX31_RUNTIME_SUMMARY: ");
    write_u64((u64)g_passed);
    write_all("/");
    write_u64((u64)g_total);
    write_all(" TPASS\n");
    if (g_passed == g_total) {
        write_all("LX31_SUITE_OK\n");
        write_all("IT02_FIRST_BOOT_MARKER\n");
        return 42;
    }
    return 1;
}
