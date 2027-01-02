/*
 * LX30-ltp-subset: freestanding static x86-64 LTP syscall conformance subset for SkyuOS.
 *
 * Compiled with:
 *   gcc -static -nostdlib -fno-stack-protector -ffreestanding -fno-pie -no-pie \
 *       -O2 -Wall -Wextra -Werror -Wl,-z,noexecstack -Wl,-z,separate-code \
 *       -Wl,-z,max-page-size=4096 -Wl,--build-id=none
 *
 * Prints `LTP_CASE <name>: PASS` (or `FAIL (<detail>)`) for every case, prints
 * `LX30_LTP_SUMMARY: <passed>/<total> PASS`, and ONLY when 100% pass prints
 * `IT02_FIRST_BOOT_MARKER\n` and calls `exit_group(42)` (otherwise `exit_group(1)`).
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
typedef int i32;
typedef u64 size_t;
typedef i64 ssize_t;

#define NULL ((void *)0)

/* ---- Linux x86-64 syscall numbers ---- */
#define SYS_READ           0
#define SYS_WRITE          1
#define SYS_CLOSE          3
#define SYS_FSTAT          5
#define SYS_POLL           7
#define SYS_LSEEK          8
#define SYS_MMAP           9
#define SYS_MPROTECT       10
#define SYS_MUNMAP         11
#define SYS_BRK            12
#define SYS_RT_SIGACTION   13
#define SYS_RT_SIGPROCMASK 14
#define SYS_RT_SIGRETURN   15
#define SYS_IOCTL          16
#define SYS_PREAD64        17
#define SYS_PWRITE64       18
#define SYS_READV          19
#define SYS_WRITEV         20
#define SYS_PIPE           22
#define SYS_SCHED_YIELD    24
#define SYS_DUP            32
#define SYS_DUP2           33
#define SYS_MSYNC          26
#define SYS_NANOSLEEP      35
#define SYS_PAUSE          34
#define SYS_GETITIMER      36
#define SYS_ALARM          37
#define SYS_SETITIMER      38
#define SYS_GETPID         39
#define SYS_SOCKET         41
#define SYS_SOCKETPAIR     53
#define SYS_CONNECT        42
#define SYS_SENDTO         44
#define SYS_RECVFROM       45
#define SYS_SENDMSG        46
#define SYS_RECVMSG        47
#define SYS_BIND           49
#define SYS_LISTEN         50
#define SYS_GETSOCKNAME    51
#define SYS_SETSOCKOPT     54
#define SYS_GETSOCKOPT     55
#define SYS_FORK           57
#define SYS_EXECVE         59
#define SYS_EXIT           60
#define SYS_WAIT4          61
#define SYS_KILL           62
#define SYS_UNAME          63
#define SYS_FCNTL          72
#define SYS_FSYNC          74
#define SYS_FDATASYNC      75
#define SYS_TRUNCATE       76
#define SYS_FTRUNCATE      77
#define SYS_GETCWD         79
#define SYS_CHDIR          80
#define SYS_FCHDIR         81
#define SYS_RMDIR          84
#define SYS_CREAT          85
#define SYS_LINK           86
#define SYS_SYMLINK        88
#define SYS_UMASK          95
#define SYS_SYSINFO        99
#define SYS_GETUID         102
#define SYS_GETGID         104
#define SYS_GETEUID        107
#define SYS_GETEGID        108
#define SYS_SETPGID        109
#define SYS_GETPPID        110
#define SYS_SETSID         112
#define SYS_SETGROUPS      116
#define SYS_SETRESUID      117
#define SYS_GETRESUID      118
#define SYS_SETRESGID      119
#define SYS_GETPGID        121
#define SYS_RT_SIGPENDING  127
#define SYS_RT_SIGTIMEDWAIT 128
#define SYS_RT_SIGSUSPEND  130
#define SYS_PRCTL          157
#define SYS_GETTID         186
#define SYS_GETXATTR       191
#define SYS_LISTXATTR      194
#define SYS_LLISTXATTR     195
#define SYS_FLISTXATTR     196
#define SYS_TIME           201
#define SYS_FUTEX          202
#define SYS_EPOLL_CREATE   213
#define SYS_GETDENTS64     217
#define SYS_TIMER_CREATE   222
#define SYS_TIMER_SETTIME  223
#define SYS_TIMER_GETTIME  224
#define SYS_TIMER_GETOVERRUN 225
#define SYS_TIMER_DELETE   226
#define SYS_CLOCK_GETTIME  228
#define SYS_CLOCK_GETRES   229
#define SYS_EXIT_GROUP     231
#define SYS_EPOLL_WAIT     232
#define SYS_EPOLL_CTL      233
#define SYS_TGKILL         234
#define SYS_INOTIFY_ADD_WATCH 254
#define SYS_INOTIFY_RM_WATCH  255
#define SYS_OPENAT         257
#define SYS_MKDIRAT        258
#define SYS_NEWFSTATAT     262
#define SYS_UNLINKAT       263
#define SYS_LINKAT         265
#define SYS_SYMLINKAT      266
#define SYS_READLINKAT     267
#define SYS_EPOLL_PWAIT    281
#define SYS_FALLOCATE      285
#define SYS_ACCEPT4        288
#define SYS_EVENTFD2       290
#define SYS_EPOLL_CREATE1  291
#define SYS_DUP3           292
#define SYS_PIPE2          293
#define SYS_INOTIFY_INIT1  294
#define SYS_PRLIMIT64      302
#define SYS_RECVMMSG       299
#define SYS_SENDMMSG       307
#define SYS_RENAMEAT2      316
#define SYS_GETRANDOM      318
#define SYS_STATX          332
#define SYS_CLONE3         435

/* ---- Linux errnos ---- */
#define EPERM   1
#define ENOENT  2
#define ESRCH   3
#define EINTR   4
#define EIO     5
#define ENXIO   6
#define E2BIG   7
#define EBADF   9
#define ECHILD  10
#define EAGAIN  11
#define ENOMEM  12
#define ETIMEDOUT 110
#define ENOEXEC 8
#define EACCES  13
#define EFAULT  14
#define EEXIST  17
#define ENOTDIR 20
#define EISDIR  21
#define EINVAL  22
#define ENOSPC  28
#define ELOOP   40
#define EOPNOTSUPP 95
#define EADDRINUSE 98
#define ETOOMANYREFS 109
#define ECONNREFUSED 111

/* ---- Open / fcntl / seek flags ---- */
#define AT_FDCWD     (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define AT_SYMLINK_FOLLOW 0x400

#define O_RDONLY    0
#define O_WRONLY    1
#define O_RDWR      2
#define O_CREAT     0100
#define O_EXCL      0200
#define O_NOCTTY    0400
#define O_TRUNC     01000
#define O_APPEND    02000
#define O_NONBLOCK  04000
#define O_DIRECTORY 0200000
#define O_CLOEXEC   02000000

#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

#define F_GETFD         1
#define F_SETFD         2
#define F_GETFL         3
#define F_SETFL         4
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC      1

/* ---- Memory flags ---- */
#define PROT_NONE     0
#define PROT_READ     1
#define PROT_WRITE    2
#define MAP_SHARED    0x01
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20
#define MS_SYNC       4

/* ---- eventfd / epoll flags ---- */
#define EFD_SEMAPHORE 1
#define EFD_NONBLOCK  O_NONBLOCK
#define EFD_CLOEXEC   O_CLOEXEC

#define POLLIN        0x001
#define EPOLL_CLOEXEC 02000000
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3
#define EPOLLIN       0x001u
#define EPOLLOUT      0x004u
#define EPOLLERR      0x008u
#define EPOLLHUP      0x010u

/* ---- inotify ---- */
#define IN_MODIFY      0x002u
#define IN_CLOSE_WRITE 0x008u
#define IN_OPEN        0x020u
#define IN_MOVED_FROM  0x040u
#define IN_MOVED_TO    0x080u
#define IN_CREATE      0x100u
#define IN_DELETE      0x200u
#define IN_ALL_EVENTS  0xfffu
#define IN_IGNORED     0x8000u
#define IN_NONBLOCK    O_NONBLOCK

/* ---- Process / clone3 / futex / signals ---- */
#define WNOHANG    1
#define WUNTRACED  2
#define WCONTINUED 8
#define WIFEXITED(s)   (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define WTERMSIG(s)    ((s) & 0x7f)
#define WIFSIGNALED(s) ((((s) & 0x7f) != 0) && (((s) & 0x7f) != 0x7f))

#define CLONE_VM             0x00000100ULL
#define CLONE_FILES          0x00000400ULL
#define CLONE_SIGHAND        0x00000800ULL
#define CLONE_THREAD         0x00010000ULL
#define CLONE_SETTLS         0x00080000ULL
#define CLONE_CHILD_CLEARTID 0x00200000ULL
#define CLONE_CHILD_SETTID   0x01000000ULL

#define FUTEX_WAIT         0
#define FUTEX_WAKE         1
#define FUTEX_WAIT_BITSET  9
#define FUTEX_PRIVATE_FLAG 128

#define SIGINT     2
#define SIGBUS     7
#define SIGKILL    9
#define SIGUSR1    10
#define SIGSEGV    11
#define SIGUSR2    12
#define SIGPIPE    13
#define SIGALRM    14
#define SIGTERM    15
#define SIGCHLD    17
#define SIGCONT    18
#define SIGSTOP    19
#define SIGTSTP    20
#define SIGTTIN    21
#define SIGTTOU    22
#define SIG_BLOCK  0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SI_TIMER    (-2)
#define SIGEV_THREAD_ID 4
#define ITIMER_REAL 0
#define SA_SIGINFO  0x00000004UL
#define SA_RESTORER 0x04000000UL
#define SA_RESTART  0x10000000UL

#define CLOCK_REALTIME  0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define RLIMIT_NOFILE   7
#define STATX_BASIC_STATS 0x7ffu

#define S_IFMT  0170000u
#define S_IFREG 0100000u
#define S_IFSOCK 0140000u

/* ---- Terminals ---- */
#define TCGETS     0x5401
#define TCSETS     0x5402
#define TIOCGPGRP  0x540f
#define TIOCSPGRP  0x5410
#define TIOCGWINSZ 0x5413
#define TIOCSWINSZ 0x5414
#define TIOCGPTN   0x80045430
#define TIOCSPTLCK 0x40045431
#define TIOCGPTPEER 0x5441

/* ---- ABI structs ---- */
struct iovec {
    void *iov_base;
    size_t iov_len;
};

struct pollfd {
    i32 fd;
    short events;
    short revents;
};

struct linux_stat {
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
    i64 st_atime;
    i64 st_atime_nsec;
    i64 st_mtime;
    i64 st_mtime_nsec;
    i64 st_ctime;
    i64 st_ctime_nsec;
    i64 __unused[3];
};

struct statx_timestamp {
    i64 tv_sec;
    u32 tv_nsec;
    i32 __reserved;
};

struct linux_statx {
    u32 stx_mask;
    u32 stx_blksize;
    u64 stx_attributes;
    u32 stx_nlink;
    u32 stx_uid;
    u32 stx_gid;
    u16 stx_mode;
    u16 __spare0[1];
    u64 stx_ino;
    u64 stx_size;
    u64 stx_blocks;
    u64 stx_attributes_mask;
    struct statx_timestamp stx_atime;
    struct statx_timestamp stx_btime;
    struct statx_timestamp stx_ctime;
    struct statx_timestamp stx_mtime;
    u32 stx_rdev_major;
    u32 stx_rdev_minor;
    u32 stx_dev_major;
    u32 stx_dev_minor;
    u64 stx_mnt_id;
    u32 stx_dio_mem_align;
    u32 stx_dio_offset_align;
    u64 __spare3[12];
};

struct linux_dirent64_hdr {
    u64 d_ino;
    i64 d_off;
    u16 d_reclen;
    u8 d_type;
} __attribute__((packed));

#define DIRENT64_NAME_OFF 19u
_Static_assert(sizeof(struct linux_dirent64_hdr) == DIRENT64_NAME_OFF, "dirent64 header size");

struct inotify_event {
    i32 wd;
    u32 mask;
    u32 cookie;
    u32 len;
};

struct epoll_event {
    u32 events;
    u64 data;
} __attribute__((packed));

struct kernel_clone_args {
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

struct kernel_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct itimerspec {
    struct timespec it_interval;
    struct timespec it_value;
};

struct timeval {
    i64 tv_sec;
    i64 tv_usec;
};

struct itimerval {
    struct timeval it_interval;
    struct timeval it_value;
};

struct sigevent {
    u64 sigev_value;
    i32 sigev_signo;
    i32 sigev_notify;
    i32 sigev_notify_thread_id;
    i32 pad[11];
};

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct rlimit64 {
    u64 rlim_cur;
    u64 rlim_max;
};

struct linux_sysinfo {
    i64 uptime;
    u64 loads[3];
    u64 totalram;
    u64 freeram;
    u64 sharedram;
    u64 bufferram;
    u64 totalswap;
    u64 freeswap;
    u16 procs;
    u16 pad;
    u32 pad2;
    u64 totalhigh;
    u64 freehigh;
    u32 mem_unit;
    u8 _f[20 - 2 * sizeof(u64) - sizeof(u32)];
};

/* Compile-time ABI size assertions matching Linux x86-64 / crates/linux-abi. */
_Static_assert(sizeof(struct linux_stat) == 144, "stat size");
_Static_assert(sizeof(struct linux_statx) == 256, "statx size");
_Static_assert(sizeof(struct epoll_event) == 12, "epoll_event size");
_Static_assert(sizeof(struct kernel_clone_args) == 88, "clone_args size");
_Static_assert(sizeof(struct kernel_sigaction) == 32, "kernel_sigaction size");
_Static_assert(sizeof(struct sigevent) == 64, "sigevent size");
_Static_assert(sizeof(struct utsname) == 390, "utsname size");
_Static_assert(sizeof(struct rlimit64) == 16, "rlimit64 size");
_Static_assert(sizeof(struct linux_sysinfo) == 112, "sysinfo size");

/* ---- Raw syscall wrappers ---- */
static inline long sc0(long nr) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr) : "rcx", "r11", "memory");
    return ret;
}

static inline long sc1(long nr, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static inline long sc2(long nr, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}

static inline long sc3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long sc4(long nr, long a1, long a2, long a3, long a4) {
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long sc5(long nr, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long sc6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

/* ---- Minimal freestanding string/memory helpers ---- */
static size_t c_strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static int c_streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int c_memcmp(const void *a, const void *b, size_t n) {
    const u8 *pa = (const u8 *)a;
    const u8 *pb = (const u8 *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

void *memset(void *dst, int c, size_t n) {
    u8 *p = (u8 *)dst;
    for (size_t i = 0; i < n; i++) {
        p[i] = (u8)c;
    }
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

static void write_all(const char *s, size_t n) {
    size_t off = 0;
    while (off < n) {
        long r = sc3(SYS_WRITE, 1, (long)(s + off), (long)(n - off));
        if (r <= 0) {
            break;
        }
        off += (size_t)r;
    }
}

static void print_str(const char *s) {
    write_all(s, c_strlen(s));
}

static void print_u64(u64 v) {
    char buf[24];
    size_t i = 0;
    if (v == 0) {
        print_str("0");
        return;
    }
    while (v > 0) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    char out[24];
    for (size_t j = 0; j < i; j++) {
        out[j] = buf[i - 1 - j];
    }
    write_all(out, i);
}

static void print_i64(i64 v) {
    if (v < 0) {
        print_str("-");
        print_u64((u64)(-(v + 1)) + 1ULL);
    } else {
        print_u64((u64)v);
    }
}

/* ---- Test harness ---- */
static u64 g_passed = 0;
static u64 g_total = 0;
static const char *g_fail_reason = NULL;
static long g_fail_val = 0;
static int g_has_fail_val = 0;

static int fail(const char *reason) {
    g_fail_reason = reason;
    g_has_fail_val = 0;
    return -1;
}

static int fail_val(const char *reason, long val) {
    g_fail_reason = reason;
    g_fail_val = val;
    g_has_fail_val = 1;
    return -1;
}

static void run_case(const char *name, int (*fn)(void)) {
    g_total++;
    g_fail_reason = NULL;
    g_has_fail_val = 0;
    int rc = fn();
    print_str("LX30_CASE ");
    print_str(name);
    if (rc == 0) {
        g_passed++;
        print_str(": TPASS\n");
    } else {
        print_str(": TFAIL (");
        print_str(g_fail_reason ? g_fail_reason : "unknown");
        if (g_has_fail_val) {
            print_str(" val=");
            print_i64(g_fail_val);
        }
        print_str(")\n");
    }
}

/* ============================================================================
 * 1. Filesystem & SnapFS tests
 * ============================================================================ */

static int case_fs_open_rw_lseek(void) {
    const char *path = "/ltp_open_rw.txt";
    const char msg[] = "skyuos-ltp-fs-payload";
    const size_t msg_len = sizeof(msg) - 1;

    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);

    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
    if (fd < 0) return fail_val("openat O_CREAT|O_EXCL failed", fd);

    long fd_dup = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd_dup != -EEXIST) {
        if (fd_dup >= 0) sc1(SYS_CLOSE, fd_dup);
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("expected -EEXIST on duplicate O_EXCL", fd_dup);
    }

    long w = sc3(SYS_WRITE, fd, (long)msg, (long)msg_len);
    if (w != (long)msg_len) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("write short/err", w);
    }

    long pos = sc3(SYS_LSEEK, fd, 0, SEEK_SET);
    if (pos != 0) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("lseek SEEK_SET", pos);
    }

    char buf[64];
    memset(buf, 0, sizeof(buf));
    long r = sc3(SYS_READ, fd, (long)buf, (long)sizeof(buf));
    int close_rc = (int)sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (r != (long)msg_len || c_memcmp(buf, msg, msg_len) != 0) {
        return fail_val("read mismatch", r);
    }
    if (close_rc != 0) return fail("close failed");
    return 0;
}

static int case_fs_trunc_append_pread_pwrite(void) {
    const char *path = "/ltp_trunc_rw.txt";
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return fail_val("openat O_TRUNC", fd);

    long w = sc3(SYS_WRITE, fd, (long)"0123456789", 10);
    if (w != 10) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("initial write", w);
    }

    long pw = sc4(SYS_PWRITE64, fd, (long)"ABCD", 4, 2);
    if (pw != 4) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("pwrite64", pw);
    }

    long cur = sc3(SYS_LSEEK, fd, 0, SEEK_CUR);
    if (cur != 10) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("pwrite64 changed fd offset", cur);
    }

    char pbuf[8];
    memset(pbuf, 0, sizeof(pbuf));
    long pr = sc4(SYS_PREAD64, fd, (long)pbuf, 6, 1);
    if (pr != 6 || c_memcmp(pbuf, "1ABCD6", 6) != 0) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("pread64 mismatch", pr);
    }

    long ft = sc2(SYS_FTRUNCATE, fd, 6);
    if (ft != 0) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("ftruncate", ft);
    }
    long end = sc3(SYS_LSEEK, fd, 0, SEEK_END);
    sc1(SYS_CLOSE, fd);
    if (end != 6) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("lseek SEEK_END after ftruncate", end);
    }

    long tr = sc2(SYS_TRUNCATE, (long)path, 4);
    if (tr != 0) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("truncate", tr);
    }

    long afd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDWR | O_APPEND, 0644);
    if (afd < 0) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("openat O_APPEND", afd);
    }
    if (sc3(SYS_WRITE, afd, (long)"XY", 2) != 2) {
        sc1(SYS_CLOSE, afd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail("O_APPEND write");
    }
    char out[8];
    memset(out, 0, sizeof(out));
    long rr = sc4(SYS_PREAD64, afd, (long)out, 8, 0);
    sc1(SYS_CLOSE, afd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (rr != 6 || c_memcmp(out, "01ABXY", 6) != 0) return fail_val("append result mismatch", rr);
    return 0;
}

static int case_fs_readv_writev(void) {
    const char *path = "/ltp_iov.txt";
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return fail_val("openat", fd);

    struct iovec wiov[3] = {
        { (void *)"AA", 2 },
        { (void *)"BBBB", 4 },
        { (void *)"CC", 2 },
    };
    long wn = sc3(SYS_WRITEV, fd, (long)wiov, 3);
    if (wn != 8) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("writev", wn);
    }
    if (sc3(SYS_LSEEK, fd, 0, SEEK_SET) != 0) {
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail("lseek");
    }

    char b1[3], b2[3], b3[4];
    memset(b1, 0, sizeof(b1));
    memset(b2, 0, sizeof(b2));
    memset(b3, 0, sizeof(b3));
    struct iovec riov[3] = {
        { b1, 2 },
        { b2, 2 },
        { b3, 4 },
    };
    long rn = sc3(SYS_READV, fd, (long)riov, 3);
    sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (rn != 8) return fail_val("readv", rn);
    if (c_memcmp(b1, "AA", 2) != 0 || c_memcmp(b2, "BB", 2) != 0 || c_memcmp(b3, "BBCC", 4) != 0) {
        return fail("readv data mismatch");
    }
    return 0;
}

static int case_fs_fstat_statx_getdents64(void) {
    const char *path = "/ltp_stat.txt";
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    long wfd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_EXCL | O_RDWR, 0644);
    if (wfd < 0) return fail_val("openat create", wfd);
    if (sc3(SYS_WRITE, wfd, (long)"012345", 6) != 6) {
        sc1(SYS_CLOSE, wfd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail("write");
    }

    struct linux_stat st;
    memset(&st, 0, sizeof(st));
    long r = sc2(SYS_FSTAT, wfd, (long)&st);
    sc1(SYS_CLOSE, wfd);
    if (r != 0) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("fstat", r);
    }
    if (st.st_size != 6 || (st.st_mode & S_IFMT) != S_IFREG) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("fstat size/mode", st.st_size);
    }

    struct linux_statx stx;
    memset(&stx, 0, sizeof(stx));
    long sr = sc5(SYS_STATX, AT_FDCWD, (long)path, 0, STATX_BASIC_STATS, (long)&stx);
    if (sr != 0 || stx.stx_size != 6 || (stx.stx_mode & S_IFMT) != S_IFREG) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("statx size/mode", sr != 0 ? sr : (long)stx.stx_size);
    }

    long dfd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail_val("openat /", dfd);
    }
    u8 dbuf[1024];
    int saw_init = 0, saw_bin = 0, saw_stat = 0;
    for (;;) {
        long n = sc3(SYS_GETDENTS64, dfd, (long)dbuf, (long)sizeof(dbuf));
        if (n < 0) {
            sc1(SYS_CLOSE, dfd);
            (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
            return fail_val("getdents64", n);
        }
        if (n == 0) break;
        long off = 0;
        while (off < n) {
            if (n - off < (long)DIRENT64_NAME_OFF) {
                sc1(SYS_CLOSE, dfd);
                (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
                return fail("getdents64 truncated header");
            }
            struct linux_dirent64_hdr hdr;
            memcpy(&hdr, dbuf + off, sizeof(hdr));
            if (hdr.d_reclen < DIRENT64_NAME_OFF + 1 || hdr.d_reclen > (u16)(n - off)) {
                sc1(SYS_CLOSE, dfd);
                (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
                return fail_val("getdents64 bad reclen", hdr.d_reclen);
            }
            const char *name = (const char *)(dbuf + off + DIRENT64_NAME_OFF);
            if (c_streq(name, "init")) saw_init = 1;
            if (c_streq(name, "bin")) saw_bin = 1;
            if (c_streq(name, "ltp_stat.txt")) saw_stat = 1;
            off += hdr.d_reclen;
        }
    }
    sc1(SYS_CLOSE, dfd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (!saw_init || !saw_bin || !saw_stat) return fail("getdents64 missing expected entry");
    return 0;
}

static int case_fs_dir_rename_unlink_rmdir(void) {
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dir/a", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dir/b", 0);
    (void)sc1(SYS_RMDIR, (long)"/ltp_dir");

    long r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_dir", 0755);
    if (r != 0) return fail_val("mkdirat", r);

    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_dir/a", O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        (void)sc1(SYS_RMDIR, (long)"/ltp_dir");
        return fail_val("openat /ltp_dir/a", fd);
    }
    long wn = sc3(SYS_WRITE, fd, (long)"ok", 2);
    sc1(SYS_CLOSE, fd);
    if (wn != 2) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dir/a", 0);
        (void)sc1(SYS_RMDIR, (long)"/ltp_dir");
        return fail_val("write /ltp_dir/a", wn);
    }

    r = sc5(SYS_RENAMEAT2, AT_FDCWD, (long)"/ltp_dir/a", AT_FDCWD, (long)"/ltp_dir/b", 0);
    if (r != 0) {
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dir/a", 0);
        (void)sc1(SYS_RMDIR, (long)"/ltp_dir");
        return fail_val("renameat2", r);
    }

    long eno = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_dir/a", O_RDONLY, 0);
    if (eno != -ENOENT) {
        if (eno >= 0) sc1(SYS_CLOSE, eno);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dir/b", 0);
        (void)sc1(SYS_RMDIR, (long)"/ltp_dir");
        return fail_val("expected -ENOENT after rename", eno);
    }

    long r2 = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dir/b", 0);
    long r3 = sc1(SYS_RMDIR, (long)"/ltp_dir");
    if (r2 != 0) return fail_val("unlinkat file", r2);
    if (r3 != 0) return fail_val("rmdir", r3);
    return 0;
}

/* Returns the wait status of `/bin/echo_exit`, started through `path` with the argument `arg`.
 * It is 73 if the first argument that arrives is "skyuos". */
static int run_echo(const char *path, const char *arg) {
    long pid = sc0(SYS_FORK);
    if (pid == 0) {
        const char *argv[] = { "/bin/echo_exit", arg, NULL };
        const char *envp[] = { "LX30_ENV=ok", NULL };
        (void)sc3(SYS_EXECVE, (long)path, (long)argv, (long)envp);
        sc1(SYS_EXIT_GROUP, 99);
        __builtin_unreachable();
    }
    int status = -1;
    (void)sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    return status;
}

/* Runs with `/ltp_up/a/b` as the working directory. */
static int parent_dir_checks(void) {
    struct linux_statx up, dot;
    long r;

    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"../../f", O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd < 0) return fail_val("create ../../f", fd);
    r = sc3(SYS_WRITE, fd, (long)"data", 4);
    sc1(SYS_CLOSE, fd);
    if (r != 4) return fail_val("write ../../f", r);
    r = sc2(SYS_TRUNCATE, (long)"../../f", 2);
    if (r != 0) return fail_val("truncate ../../f", r);
    r = sc5(SYS_STATX, AT_FDCWD, (long)"/ltp_up/f", 0, STATX_BASIC_STATS, (long)&up);
    if (r != 0 || up.stx_size != 2) return fail_val("statx /ltp_up/f", r);

    r = sc5(SYS_RENAMEAT2, AT_FDCWD, (long)"../../f", AT_FDCWD, (long)"../g", 0);
    if (r != 0) return fail_val("rename ../../f ../g", r);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"../g", 0);
    if (r != 0) return fail_val("unlink ../g", r);

    /* `..` from an open directory, and past `/`. */
    long dfd = sc4(SYS_OPENAT, AT_FDCWD, (long)"..", O_RDONLY | O_DIRECTORY, 0);
    if (dfd < 0) return fail_val("open ..", dfd);
    r = sc5(SYS_STATX, dfd, (long)"..", 0, STATX_BASIC_STATS, (long)&up);
    /* A device and a `/proc` file, not new files with their names. */
    long zero = sc4(SYS_OPENAT, dfd, (long)"../../dev/zero", O_CREAT | O_RDWR, 0644);
    long stat = sc4(SYS_OPENAT, dfd, (long)"../../proc/self/stat", O_RDONLY, 0);
    /* A `..` leaves a directory that must be there. */
    long gone = sc4(SYS_OPENAT, dfd, (long)"missing/../../../dev/zero", O_RDONLY, 0);
    long file = sc4(SYS_OPENAT, dfd, (long)"../../init/../dev/zero", O_RDONLY, 0);
    sc1(SYS_CLOSE, dfd);
    if (r != 0) return fail_val("statx .. of a directory fd", r);
    if (zero < 0) return fail_val("open ../../dev/zero", zero);
    if (stat < 0) return fail_val("open ../../proc/self/stat", stat);
    if (gone != -ENOENT) return fail_val("open missing/../../../dev/zero", gone);
    if (file != -ENOTDIR) return fail_val("open ../../init/../dev/zero", file);
    char buf[8];
    long zeros = sc3(SYS_READ, zero, (long)buf, 8);
    r = sc3(SYS_READ, stat, (long)buf, 8);
    sc1(SYS_CLOSE, zero);
    sc1(SYS_CLOSE, stat);
    if (zeros != 8) return fail_val("read ../../dev/zero", zeros);
    if (r != 8) return fail_val("read ../../proc/self/stat", r);
    r = sc5(SYS_STATX, AT_FDCWD, (long)"../../../../ltp_up", 0, STATX_BASIC_STATS, (long)&dot);
    if (r != 0) return fail_val("statx past /", r);
    if (up.stx_ino != dot.stx_ino) return fail("two paths to one directory differ");

    /* `..` follows a directory that moves. */
    r = sc5(SYS_RENAMEAT2, AT_FDCWD, (long)"/ltp_up/a/b", AT_FDCWD, (long)"/ltp_up/b", 0);
    if (r != 0) return fail_val("move the working directory", r);
    r = sc5(SYS_STATX, AT_FDCWD, (long)"..", 0, STATX_BASIC_STATS, (long)&dot);
    if (r != 0) return fail_val("statx .. after a move", r);
    if (up.stx_ino != dot.stx_ino) return fail(".. is still the old parent");

    int status = run_echo("../../bin/echo_exit", "skyuos");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 73) {
        return fail_val("execve ../../bin/echo_exit", status);
    }
    return 0;
}

static int case_fs_parent_dir_paths(void) {
    long r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_up", 0755);
    if (r == 0) r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_up/a", 0755);
    if (r == 0) r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_up/a/b", 0755);
    if (r == 0) r = sc1(SYS_CHDIR, (long)"/ltp_up/a/b");
    int rc = r == 0 ? parent_dir_checks() : fail_val("mkdirat or chdir", r);

    r = sc1(SYS_CHDIR, (long)"/");
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_up/f", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_up/a/g", 0);
    (void)sc1(SYS_RMDIR, (long)"/ltp_up/b");
    (void)sc1(SYS_RMDIR, (long)"/ltp_up/a/b");
    (void)sc1(SYS_RMDIR, (long)"/ltp_up/a");
    long gone = sc1(SYS_RMDIR, (long)"/ltp_up");
    if (rc == 0 && r != 0) return fail_val("chdir /", r);
    if (rc == 0 && gone != 0) return fail_val("rmdir", gone);
    return rc;
}

/* Runs with `/ltp_ln` as the working directory. */
static int link_checks(void) {
    struct linux_statx st;
    char buf[64];
    long r;

    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"d/f", O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd < 0) return fail_val("create d/f", fd);
    r = sc3(SYS_WRITE, fd, (long)"data", 4);
    sc1(SYS_CLOSE, fd);
    if (r != 4) return fail_val("write d/f", r);

    /* A symbolic link to a directory, and one with a relative target inside it. */
    r = sc2(SYS_SYMLINK, (long)"d", (long)"ds");
    if (r == 0) r = sc3(SYS_SYMLINKAT, (long)"../d/f", AT_FDCWD, (long)"ds/s");
    if (r != 0) return fail_val("symlink", r);
    r = sc2(SYS_SYMLINK, (long)"x", (long)"ds");
    if (r != -EEXIST) return fail_val("symlink over a link", r);
    r = sc4(SYS_READLINKAT, AT_FDCWD, (long)"d/s", (long)buf, sizeof(buf));
    if (r != 6 || c_memcmp(buf, "../d/f", 6) != 0) return fail_val("readlinkat", r);
    r = sc5(SYS_STATX, AT_FDCWD, (long)"d/s", AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, (long)&st);
    if (r != 0 || st.stx_mode != 0120777 || st.stx_size != 6) {
        return fail_val("statx of the link", r != 0 ? r : st.stx_mode);
    }

    /* A hard link keeps the file when the first name goes away. */
    r = sc2(SYS_LINK, (long)"ds/f", (long)"hard");
    if (r != 0) return fail_val("link", r);
    r = sc5(SYS_LINKAT, AT_FDCWD, (long)"ds/s", AT_FDCWD, (long)"hard2", AT_SYMLINK_FOLLOW);
    if (r != 0) return fail_val("linkat AT_SYMLINK_FOLLOW", r);
    r = sc5(SYS_STATX, AT_FDCWD, (long)"d/f", 0, STATX_BASIC_STATS, (long)&st);
    if (r != 0 || st.stx_nlink != 3) return fail_val("link count", r != 0 ? r : st.stx_nlink);
    r = sc5(SYS_LINKAT, AT_FDCWD, (long)"d", AT_FDCWD, (long)"d2", 0);
    if (r != -EPERM) return fail_val("linkat of a directory", r);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"d/f", 0);
    if (r == 0) r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"hard2", 0);
    if (r != 0) return fail_val("unlinkat", r);
    fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"hard", O_RDONLY, 0);
    if (fd < 0) return fail_val("open hard", fd);
    r = sc3(SYS_READ, fd, (long)buf, sizeof(buf));
    long names = sc3(SYS_FLISTXATTR, fd, (long)buf + 8, 8);
    sc1(SYS_CLOSE, fd);
    if (r != 4 || c_memcmp(buf, "data", 4) != 0) return fail_val("read hard", r);
    if (names != 0) return fail_val("flistxattr", names);

    /* Now `ds/s` is broken: `O_CREAT` makes the file it leads to. */
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"ds/s", O_RDONLY, 0);
    if (r != -ENOENT) return fail_val("open a broken link", r);
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"ds/s", O_CREAT | O_EXCL | O_RDWR, 0644);
    if (r != -EEXIST) return fail_val("O_EXCL through a broken link", r);
    r = sc3(SYS_LISTXATTR, (long)"ds/s", (long)buf, sizeof(buf));
    if (r != -ENOENT) return fail_val("listxattr of a broken link", r);
    r = sc3(SYS_LLISTXATTR, (long)"ds/s", (long)buf, sizeof(buf));
    if (r != 0) return fail_val("llistxattr", r);
    fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"ds/s", O_CREAT | O_RDWR, 0644);
    if (fd < 0) return fail_val("O_CREAT through a broken link", fd);
    sc1(SYS_CLOSE, fd);
    r = sc4(SYS_GETXATTR, (long)"d/f", (long)"user.a", (long)buf, sizeof(buf));
    if (r != -EOPNOTSUPP) return fail_val("getxattr", r);

    r = sc1(SYS_CHDIR, (long)"ds");
    if (r != 0) return fail_val("chdir through a link", r);
    r = sc2(SYS_GETCWD, (long)buf, sizeof(buf));
    if (r != 10 || !c_streq(buf, "/ltp_ln/d")) return fail_val("getcwd", r);
    return 0;
}

/* Walks a tree like `find -exec` and `tar`: into each directory by descriptor and back. */
static int fchdir_checks(long top, long sub) {
    char cwd[64];
    long r = sc1(SYS_FCHDIR, sub);
    if (r != 0) return fail_val("fchdir down", r);
    r = sc2(SYS_GETCWD, (long)cwd, sizeof(cwd));
    if (r != 16 || c_memcmp(cwd, "/ltp_walk/a/sub", 16) != 0) return fail_val("getcwd", r);
    r = sc2(SYS_CREAT, (long)"here", 0600);
    if (r < 0) return fail_val("creat", r);
    r = sc1(SYS_FCHDIR, r);
    if (r != -ENOTDIR) return fail_val("fchdir to a file", r);
    r = sc5(SYS_RENAMEAT2, top, (long)"a", top, (long)"moved", 0);
    if (r != 0) return fail_val("renameat2", r);
    r = sc2(SYS_GETCWD, (long)cwd, sizeof(cwd));
    if (r != 20 || c_memcmp(cwd, "/ltp_walk/moved/sub", 20) != 0) return fail_val("moved", r);
    r = sc1(SYS_FCHDIR, top);
    if (r != 0) return fail_val("fchdir up", r);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"moved/sub/here", 0);
    if (r != 0) return fail_val("unlinkat from the top", r);
    return 0;
}

static int case_fs_fchdir(void) {
    (void)sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_walk", 0755);
    (void)sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_walk/a", 0755);
    (void)sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_walk/a/sub", 0755);
    long top = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_walk", O_RDONLY | O_DIRECTORY, 0);
    if (top < 0) return fail_val("open top", top);
    long sub = sc4(SYS_OPENAT, top, (long)"a/sub", O_RDONLY | O_DIRECTORY, 0);
    if (sub < 0) return fail_val("open sub", sub);
    int rc = fchdir_checks(top, sub);
    long r = sc1(SYS_CHDIR, (long)"/");
    if (rc == 0 && r != 0) return fail_val("chdir", r);
    sc1(SYS_CLOSE, top);
    sc1(SYS_CLOSE, sub);
    if (rc != 0) return rc;
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_walk/moved/sub", AT_REMOVEDIR);
    if (r != 0) return fail_val("rmdir sub", r);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_walk/moved", AT_REMOVEDIR);
    if (r != 0) return fail_val("rmdir moved", r);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_walk", AT_REMOVEDIR);
    if (r != 0) return fail_val("rmdir top", r);
    r = sc1(SYS_EPOLL_CREATE, 1);
    if (r < 0) return fail_val("epoll_create", r);
    sc1(SYS_CLOSE, r);
    return 0;
}

static int case_fs_links_and_xattr(void) {
    long r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_ln", 0755);
    if (r == 0) r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_ln/d", 0755);
    if (r == 0) r = sc1(SYS_CHDIR, (long)"/ltp_ln");
    int rc = r == 0 ? link_checks() : fail_val("mkdirat or chdir", r);

    r = sc1(SYS_CHDIR, (long)"/");
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ln/d/s", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ln/d/f", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ln/hard", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ln/hard2", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ln/ds", 0);
    (void)sc1(SYS_RMDIR, (long)"/ltp_ln/d");
    long gone = sc1(SYS_RMDIR, (long)"/ltp_ln");
    if (rc == 0 && r != 0) return fail_val("chdir /", r);
    if (rc == 0 && gone != 0) return fail_val("rmdir", gone);
    return rc;
}

/* Checks that `fd` still has the 8192 bytes of 'o' that case_fs_open_deleted_file wrote. */
static int still_has_old_data(long fd, const char *when) {
    struct linux_stat st;
    char buf[4];
    long r = sc2(SYS_FSTAT, fd, (long)&st);
    if (r != 0) return fail_val(when, r);
    if (st.st_nlink != 0 || st.st_size != 8192) return fail(when);
    r = sc4(SYS_PREAD64, fd, (long)buf, sizeof(buf), 8188);
    if (r != 4 || c_memcmp(buf, "oooo", 4) != 0) return fail_val(when, r);
    return 0;
}

static int deleted_file_checks(long fd) {
    char page[4096];
    long r;
    for (size_t i = 0; i < sizeof(page); i++) page[i] = 'o';
    for (int i = 0; i < 2; i++) {
        r = sc3(SYS_WRITE, fd, (long)page, sizeof(page));
        if (r != (long)sizeof(page)) return fail_val("write", r);
    }
    long map = sc6(SYS_MMAP, 0, 8192, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map < 0) return fail_val("mmap", map);

    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_del", 0);
    if (r != 0) return fail_val("unlinkat", r);
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_del", O_RDONLY, 0);
    if (r != -ENOENT) return fail_val("open after unlinkat", r);
    if (still_has_old_data(fd, "after unlinkat") != 0) return 1;

    /* A new file gets the name. The child closes its descriptor by exiting. */
    long new_fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_del", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (new_fd < 0) return fail_val("create the same name", new_fd);
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork", pid);
    if (pid == 0) {
        r = sc4(SYS_PWRITE64, fd, (long)"c", 1, 0);
        sc1(SYS_EXIT_GROUP, r == 1 ? 0 : 1);
        __builtin_unreachable();
    }
    int status = 0;
    r = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (r != pid || status != 0) return fail_val("child", status);
    if (still_has_old_data(fd, "after the child") != 0) return 1;

    /* `rename` replaces the new file while it is open. */
    long third = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_del2", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (third < 0) return fail_val("create /ltp_del2", third);
    sc1(SYS_CLOSE, third);
    r = sc5(SYS_RENAMEAT2, AT_FDCWD, (long)"/ltp_del2", AT_FDCWD, (long)"/ltp_del", 0);
    if (r != 0) return fail_val("renameat2", r);
    r = sc3(SYS_WRITE, new_fd, (long)"new", 3);
    if (r != 3) return fail_val("write to the replaced file", r);
    sc1(SYS_CLOSE, new_fd);

    /* Only the mapping is left. Its second page has not been touched before. */
    sc1(SYS_CLOSE, fd);
    if (((volatile char *)map)[8191] != 'o') return fail("mapping after close");
    r = sc2(SYS_MUNMAP, map, 8192);
    if (r != 0) return fail_val("munmap", r);
    return 0;
}

/* Runs with `/ltp_dv` as the working directory. */
static int dev_link_checks(void) {
    struct linux_statx st;
    char buf[64];
    char path[] = "/proc/self/fd/?";
    char dev_path[] = "/dev/fd/?";
    long r;

    /* A shell redirects output to a link to `/dev/null`. */
    r = sc2(SYS_SYMLINK, (long)"/dev/null", (long)"null");
    if (r == 0) r = sc2(SYS_SYMLINK, (long)"/dev", (long)"dev");
    if (r != 0) return fail_val("symlink", r);
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"null", O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) return fail_val("open a link to /dev/null", fd);
    r = sc3(SYS_WRITE, fd, (long)"data", 4);
    sc1(SYS_CLOSE, fd);
    if (r != 4) return fail_val("write to /dev/null", r);
    r = sc5(SYS_STATX, AT_FDCWD, (long)"dev/null", 0, STATX_BASIC_STATS, (long)&st);
    if (r != 0 || (st.stx_mode & 0170000) != 0020000) {
        return fail_val("statx dev/null", r != 0 ? r : st.stx_mode);
    }
    r = sc4(SYS_READLINKAT, AT_FDCWD, (long)"dev/fd", (long)buf, sizeof(buf));
    if (r != 13 || c_memcmp(buf, "/proc/self/fd", 13) != 0) return fail_val("readlink dev/fd", r);

    /* A file that is opened again by its descriptor has a second offset. */
    fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"f", O_CREAT | O_EXCL | O_RDWR, 0644);
    if (fd < 0 || fd > 9) return fail_val("create f", fd);
    r = sc3(SYS_WRITE, fd, (long)"data", 4);
    if (r != 4) return fail_val("write f", r);
    path[14] = dev_path[8] = (char)('0' + fd);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"f", 0);
    if (r != 0) return fail_val("unlink f", r);
    long again = sc4(SYS_OPENAT, AT_FDCWD, (long)dev_path, O_RDONLY, 0);
    if (again < 0) return fail_val("open /dev/fd/N of a deleted file", again);
    r = sc3(SYS_READ, again, (long)buf, sizeof(buf));
    sc1(SYS_CLOSE, again);
    if (r != 4 || c_memcmp(buf, "data", 4) != 0) return fail_val("read the deleted file", r);
    r = sc4(SYS_READLINKAT, AT_FDCWD, (long)path, (long)buf, sizeof(buf));
    if (r != 19 || c_memcmp(buf, "/ltp_dv/f (deleted)", 19) != 0) {
        return fail_val("readlink of a deleted file", r);
    }
    sc1(SYS_CLOSE, fd);
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)dev_path, O_RDONLY, 0);
    if (r != -ENOENT) return fail_val("open a closed descriptor", r);

    /* A pipe by its path, as in `diff <(a) <(b)`. */
    int p[2];
    r = sc2(SYS_PIPE2, (long)p, 0);
    if (r != 0 || p[0] > 9) return fail_val("pipe2", r);
    r = sc3(SYS_WRITE, p[1], (long)"pipe", 4);
    sc1(SYS_CLOSE, p[1]);
    if (r != 4) return fail_val("write to the pipe", r);
    dev_path[8] = (char)('0' + p[0]);
    again = sc4(SYS_OPENAT, AT_FDCWD, (long)dev_path, O_RDONLY, 0);
    sc1(SYS_CLOSE, p[0]);
    if (again < 0) return fail_val("open /dev/fd/N of a pipe", again);
    r = sc3(SYS_READ, again, (long)buf, sizeof(buf));
    long end = sc3(SYS_READ, again, (long)buf + 8, 8);
    sc1(SYS_CLOSE, again);
    if (r != 4 || c_memcmp(buf, "pipe", 4) != 0) return fail_val("read the pipe", r);
    if (end != 0) return fail_val("read the end of the pipe", end);

    /* A program by its descriptor, as `fexecve` starts it. */
    fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/bin/echo_exit", O_RDONLY, 0);
    if (fd < 0 || fd > 9) return fail_val("open echo_exit", fd);
    path[14] = (char)('0' + fd);
    int status = run_echo(path, "skyuos");
    sc1(SYS_CLOSE, fd);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 73) {
        return fail_val("execve /proc/self/fd/N", status);
    }
    return 0;
}

static int case_fs_dev_links(void) {
    long r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_dv", 0755);
    if (r == 0) r = sc1(SYS_CHDIR, (long)"/ltp_dv");
    int rc = r == 0 ? dev_link_checks() : fail_val("mkdirat or chdir", r);

    r = sc1(SYS_CHDIR, (long)"/");
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dv/f", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dv/null", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_dv/dev", 0);
    long gone = sc1(SYS_RMDIR, (long)"/ltp_dv");
    if (rc == 0 && r != 0) return fail_val("chdir /", r);
    if (rc == 0 && gone != 0) return fail_val("rmdir", gone);
    return rc;
}

static int case_fs_open_deleted_file(void) {
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_del", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return fail_val("openat", fd);
    int rc = deleted_file_checks(fd);
    if (rc != 0) (void)sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_del2", 0);
    long gone = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_del", 0);
    if (rc == 0 && gone != 0) return fail_val("last unlinkat", gone);
    return rc;
}

struct wanted_event {
    u32 mask;
    const char *name;
};

/* Reads events from `fd` until it has the `count` in `want`, all of watch `wd`. Blocks if it has
 * to wait for them. */
static int read_events(long fd, i32 wd, const struct wanted_event *want, size_t count) {
    char buf[512];
    u32 cookie = 0;
    size_t seen = 0;
    while (seen < count) {
        long n = sc3(SYS_READ, fd, (long)buf, sizeof(buf));
        if (n <= 0) return fail_val("read events", n);
        for (long off = 0; off < n; seen++) {
            struct inotify_event ev;
            memcpy(&ev, buf + off, sizeof(ev));
            if (seen >= count) return fail_val("unexpected event", ev.mask);
            if (ev.wd != wd || ev.mask != want[seen].mask) return fail_val("event", ev.mask);
            const char *name = ev.len ? buf + off + sizeof(ev) : "";
            if (!c_streq(name, want[seen].name)) return fail(name);
            /* Both events of a rename have the same number, and others have none. */
            if (ev.mask == IN_MOVED_FROM) cookie = ev.cookie;
            if ((ev.cookie != 0) != ((ev.mask & (IN_MOVED_FROM | IN_MOVED_TO)) != 0)
                || (ev.mask == IN_MOVED_TO && ev.cookie != cookie)) {
                return fail_val("cookie", ev.cookie);
            }
            off += (long)sizeof(ev) + ev.len;
        }
    }
    return 0;
}

/* Saves a file as editors do: writes a new one and gives it the old name. */
static long save_like_an_editor(void) {
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/ltp_ino/new", O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) return fd;
    long r = sc3(SYS_WRITE, fd, (long)"new", 3);
    if (r != 3) return r;
    sc1(SYS_CLOSE, fd);
    return sc5(SYS_RENAMEAT2, AT_FDCWD, (long)"/ltp_ino/new", AT_FDCWD, (long)"/ltp_ino/f", 0);
}

static int inotify_checks(long ino) {
    long wd = sc3(SYS_INOTIFY_ADD_WATCH, ino, (long)"/ltp_ino", IN_ALL_EVENTS);
    if (wd != 1) return fail_val("inotify_add_watch", wd);

    /* The parent blocks in `read` until the child has done something. */
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork", pid);
    if (pid == 0) {
        struct { i64 sec, nsec; } nap = { 0, 20000000 };
        sc2(SYS_NANOSLEEP, (long)&nap, 0);
        sc1(SYS_EXIT_GROUP, save_like_an_editor() == 0 ? 0 : 1);
        __builtin_unreachable();
    }
    static const struct wanted_event saved[] = {
        { IN_CREATE, "new" }, { IN_OPEN, "new" }, { IN_MODIFY, "new" },
        { IN_CLOSE_WRITE, "new" }, { IN_MOVED_FROM, "new" }, { IN_MOVED_TO, "f" },
    };
    if (read_events(ino, 1, saved, 6) != 0) return 1;
    int status = 0;
    long r = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (r != pid || status != 0) return fail_val("child", status);

    /* `epoll` as Node.js uses it. */
    long ep = sc1(SYS_EPOLL_CREATE1, EPOLL_CLOEXEC);
    if (ep < 0) return fail_val("epoll_create1", ep);
    struct epoll_event ev = { EPOLLIN, 5 };
    r = sc4(SYS_EPOLL_CTL, ep, EPOLL_CTL_ADD, ino, (long)&ev);
    if (r == 0) r = sc4(SYS_EPOLL_WAIT, ep, (long)&ev, 1, 0);
    if (r != 0) return fail_val("epoll_wait before", r);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ino/f", 0);
    if (r != 0) return fail_val("unlinkat", r);
    ev.events = 0;
    r = sc4(SYS_EPOLL_WAIT, ep, (long)&ev, 1, 0);
    sc1(SYS_CLOSE, ep);
    if (r != 1 || ev.events != EPOLLIN) return fail_val("epoll_wait after", r);

    r = sc2(SYS_INOTIFY_RM_WATCH, ino, wd);
    if (r != 0) return fail_val("inotify_rm_watch", r);
    static const struct wanted_event last[] = { { IN_DELETE, "f" }, { IN_IGNORED, "" } };
    if (read_events(ino, 1, last, 2) != 0) return 1;

    r = sc3(SYS_FCNTL, ino, F_SETFL, IN_NONBLOCK);
    if (r != 0) return fail_val("fcntl", r);
    char buf[64];
    r = sc3(SYS_READ, ino, (long)buf, sizeof(buf));
    if (r != -EAGAIN) return fail_val("read without events", r);
    return 0;
}

static int case_fs_inotify(void) {
    long r = sc3(SYS_MKDIRAT, AT_FDCWD, (long)"/ltp_ino", 0700);
    if (r != 0) return fail_val("mkdirat", r);
    long ino = sc1(SYS_INOTIFY_INIT1, O_CLOEXEC);
    if (ino < 0) return fail_val("inotify_init1", ino);
    int rc = inotify_checks(ino);
    sc1(SYS_CLOSE, ino);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ino/new", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ino/f", 0);
    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/ltp_ino", AT_REMOVEDIR);
    if (rc == 0 && r != 0) return fail_val("rmdir", r);
    return rc;
}

static int case_fs_fsync_fdatasync(void) {
    const char *path = "/ltp_sync.txt";
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return fail_val("openat", fd);
    if (sc3(SYS_WRITE, fd, (long)"syncdata", 8) != 8) {
        sc1(SYS_CLOSE, fd);
        return fail("write");
    }
    long r1 = sc1(SYS_FSYNC, fd);
    long r2 = sc1(SYS_FDATASYNC, fd);
    sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (r1 != 0) return fail_val("fsync", r1);
    if (r2 != 0) return fail_val("fdatasync", r2);
    return 0;
}

/* `/large.bin` is a file of 'x' from the image: 128 MiB, or 256 KiB in debug builds. */
static int case_fs_truncate_unlink_large(void) {
    const char *path = "/large.bin";
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDWR, 0);
    if (fd < 0) return fail_val("open large file", fd);
    long end = sc3(SYS_LSEEK, fd, 0, SEEK_END);
    if (end < 256L << 10) return fail_val("size before", end);
    const long half = end / 2;

    long r = sc2(SYS_FTRUNCATE, fd, half + 1);
    if (r != 0) return fail_val("ftruncate", r);
    end = sc3(SYS_LSEEK, fd, 0, SEEK_END);
    if (end != half + 1) return fail_val("size after ftruncate", end);
    char tail[4] = { 0 };
    r = sc4(SYS_PREAD64, fd, (long)tail, sizeof(tail), half - 1);
    if (r != 2 || tail[0] != 'x' || tail[1] != 'x') return fail_val("read at new end", r);
    sc1(SYS_CLOSE, fd);

    r = sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (r != 0) return fail_val("unlinkat", r);
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (r != -ENOENT) return fail_val("open after unlinkat", r);
    return 0;
}

static int case_fs_negative_errnos(void) {
    long r;
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"/does_not_exist_lx30", O_RDONLY, 0);
    if (r != -ENOENT) return fail_val("expected ENOENT", r);

    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"/init", O_CREAT | O_EXCL | O_RDONLY, 0644);
    if (r != -EEXIST) return fail_val("expected EEXIST", r);

    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"/bin", O_WRONLY, 0);
    if (r != -EISDIR) return fail_val("expected EISDIR", r);

    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"/init/child", O_RDONLY, 0);
    if (r != -ENOTDIR) return fail_val("expected ENOTDIR", r);

    char b[8];
    r = sc3(SYS_READ, 999, (long)b, 8);
    if (r != -EBADF) return fail_val("expected EBADF", r);

    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/init", O_RDONLY, 0);
    if (fd < 0) return fail_val("openat /init", fd);
    r = sc3(SYS_READ, fd, 0x0000000000000000L, 16);
    sc1(SYS_CLOSE, fd);
    if (r != -EFAULT) return fail_val("expected EFAULT", r);
    return 0;
}

/* ============================================================================
 * 2. Memory tests
 * ============================================================================ */

static int case_mm_mmap_anon_demand(void) {
    const size_t len = 4 * 4096;
    long addr = sc6(SYS_MMAP, 0, (long)len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr < 0 && addr > -4096) return fail_val("mmap anon", addr);

    u8 *p = (u8 *)addr;
    /* Demand-page check: zero-filled then writable across all 4 pages. */
    for (size_t i = 0; i < len; i += 4096) {
        if (p[i] != 0) {
            sc2(SYS_MUNMAP, addr, (long)len);
            return fail("anon page not zero");
        }
        p[i] = (u8)(0xA0 + (i / 4096));
        p[i + 4095] = (u8)(0x50 + (i / 4096));
    }
    for (size_t i = 0; i < len; i += 4096) {
        if (p[i] != (u8)(0xA0 + (i / 4096)) || p[i + 4095] != (u8)(0x50 + (i / 4096))) {
            sc2(SYS_MUNMAP, addr, (long)len);
            return fail("anon page data mismatch");
        }
    }
    long u = sc2(SYS_MUNMAP, addr, (long)len);
    if (u != 0) return fail_val("munmap", u);
    return 0;
}

static int case_mm_mmap_file_private(void) {
    const char *path = "/ltp_mmap.txt";
    const char payload[] = "FILE_MMAP_PRIVATE_COW_CHECK";
    const size_t plen = sizeof(payload) - 1;
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return fail_val("openat", fd);
    if (sc3(SYS_WRITE, fd, (long)payload, (long)plen) != (long)plen) {
        sc1(SYS_CLOSE, fd);
        return fail("write");
    }

    long addr = sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (addr < 0 && addr > -4096) {
        sc1(SYS_CLOSE, fd);
        return fail_val("mmap file private", addr);
    }

    char *p = (char *)addr;
    if (c_memcmp(p, payload, plen) != 0) {
        sc2(SYS_MUNMAP, addr, 4096);
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail("mmap file initial content mismatch");
    }
    volatile char *vp = (volatile char *)addr;
    vp[0] = 'X';
    if (vp[0] != 'X') {
        sc2(SYS_MUNMAP, addr, 4096);
        sc1(SYS_CLOSE, fd);
        (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
        return fail("mmap private write failed");
    }

    char disk[64];
    memset(disk, 0, sizeof(disk));
    long rr = sc4(SYS_PREAD64, fd, (long)disk, (long)plen, 0);
    sc2(SYS_MUNMAP, addr, 4096);
    sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (rr != (long)plen || c_memcmp(disk, payload, plen) != 0) {
        return fail("MAP_PRIVATE mutation leaked to file");
    }
    return 0;
}

#define SHM_TEXT 4096
#define SHM_SIZE 8192

static long map_shared(long fd, int prot) {
    return sc6(SYS_MMAP, 0, SHM_SIZE, prot, MAP_SHARED, fd, 0);
}

/* Waits until the first word of the mapping, a futex, is no longer `old`. */
static void wait_for_turn(volatile u32 *turn, u32 old) {
    while (*turn == old) (void)sc4(SYS_FUTEX, (long)turn, FUTEX_WAIT, old, 0);
}

static void give_turn(volatile u32 *turn, u32 next) {
    *turn = next;
    (void)sc3(SYS_FUTEX, (long)turn, FUTEX_WAKE, 1);
}

/* The other process. It has its own descriptor and mapping, and uses calls too. */
static int shared_map_child(void) {
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/shm/ltp_shm", O_RDWR, 0);
    if (fd < 0) return 1;
    long addr = map_shared(fd, PROT_READ | PROT_WRITE);
    if (addr < 0 && addr > -4096) return 2;
    volatile u32 *turn = (volatile u32 *)addr;
    wait_for_turn(turn, 0);
    char buf[6];
    if (c_memcmp((const char *)addr + SHM_TEXT, "parent", 6) != 0) return 3;
    if (sc4(SYS_PREAD64, fd, (long)buf, 6, SHM_TEXT) != 6) return 4;
    if (c_memcmp(buf, "parent", 6) != 0) return 5;
    if (sc4(SYS_PWRITE64, fd, (long)"child!", 6, SHM_TEXT) != 6) return 6;
    give_turn(turn, 2);
    return 0;
}

static int shared_map_checks(long fd) {
    long rc = sc4(SYS_FALLOCATE, fd, 0, 0, SHM_SIZE);
    if (rc != 0) return fail_val("fallocate", rc);
    rc = sc3(SYS_LSEEK, fd, 0, SEEK_END);
    if (rc != SHM_SIZE) return fail_val("size after fallocate", rc);
    rc = sc4(SYS_FALLOCATE, fd, 3, 0, 4096); /* FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE */
    if (rc != -EOPNOTSUPP) return fail_val("fallocate to punch a hole", rc);

    /* sem_open makes the file under another name first, so no one sees it half done. */
    rc = sc5(SYS_LINKAT, AT_FDCWD, (long)"/dev/shm/ltp_tmp", AT_FDCWD, (long)"/dev/shm/ltp_shm", 0);
    if (rc != 0) return fail_val("linkat", rc);
    rc = sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/dev/shm/ltp_tmp", 0);
    if (rc != 0) return fail_val("unlinkat", rc);

    long addr = map_shared(fd, PROT_READ | PROT_WRITE);
    if (addr < 0 && addr > -4096) return fail_val("mmap", addr);
    volatile u32 *turn = (volatile u32 *)addr;
    volatile char *text = (volatile char *)addr + SHM_TEXT;
    int status = 0;
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork", pid);
    if (pid == 0) {
        sc1(SYS_EXIT_GROUP, shared_map_child());
        __builtin_unreachable();
    }
    for (int i = 0; i < 6; i++) text[i] = "parent"[i];
    give_turn(turn, 1);
    while (*turn == 1) {
        /* Not for ever, in case the child has failed. */
        struct timespec limit = {5, 0};
        rc = sc4(SYS_FUTEX, (long)turn, FUTEX_WAIT, 1, (long)&limit);
        if (rc != 0 && rc != -EAGAIN) break;
    }
    rc = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (rc != pid || status != 0) return fail_val("child's status", status);
    if (*turn != 2 || c_memcmp((const char *)text, "child!", 6) != 0) {
        return fail("the child's changes are missing");
    }

    /* The file has what was written to memory, now and after munmap. */
    text[0] = 'C';
    rc = sc3(SYS_MSYNC, addr, SHM_SIZE, MS_SYNC);
    if (rc != 0) return fail_val("msync", rc);
    text[5] = '?';
    rc = sc2(SYS_MUNMAP, addr, SHM_SIZE);
    if (rc != 0) return fail_val("munmap", rc);
    char buf[6];
    rc = sc4(SYS_PREAD64, fd, (long)buf, 6, SHM_TEXT);
    if (rc != 6 || c_memcmp(buf, "Child?", 6) != 0) return fail_val("pread64", rc);

    /* Memory behind the end of the file can't be used. */
    addr = map_shared(fd, PROT_READ | PROT_WRITE);
    if (addr < 0 && addr > -4096) return fail_val("second mmap", addr);
    text = (volatile char *)addr + SHM_TEXT;
    if (text[0] != 'C') return fail("second mapping");
    rc = sc2(SYS_FTRUNCATE, fd, 10);
    if (rc != 0) return fail_val("ftruncate", rc);
    pid = sc0(SYS_FORK);
    if (pid == 0) {
        text[0] = 'x';
        sc1(SYS_EXIT_GROUP, 0);
        __builtin_unreachable();
    }
    rc = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (rc != pid || !WIFSIGNALED(status) || WTERMSIG(status) != SIGBUS) {
        return fail_val("write behind the end of the file", status);
    }
    (void)sc2(SYS_MUNMAP, addr, SHM_SIZE);

    /* A file that is open for reading can't be changed this way. */
    long reader = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/shm/ltp_shm", O_RDONLY, 0);
    rc = map_shared(reader, PROT_READ | PROT_WRITE);
    if (rc != -EACCES) return fail_val("writable map of a read-only descriptor", rc);
    addr = map_shared(reader, PROT_READ);
    rc = sc3(SYS_MPROTECT, addr, SHM_SIZE, PROT_READ | PROT_WRITE);
    if (rc != -EACCES) return fail_val("mprotect", rc);
    (void)sc2(SYS_MUNMAP, addr, SHM_SIZE);
    (void)sc1(SYS_CLOSE, reader);
    return 0;
}

static int case_mm_shared_file_map(void) {
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/shm/ltp_tmp", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return fail_val("openat", fd);
    int rc = shared_map_checks(fd);
    (void)sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/dev/shm/ltp_tmp", 0);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)"/dev/shm/ltp_shm", 0);
    return rc;
}

static int case_mm_mprotect_munmap(void) {
    long addr = sc6(SYS_MMAP, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr < 0 && addr > -4096) return fail_val("mmap", addr);
    volatile u32 *p = (volatile u32 *)addr;
    *p = 0x12345678u;

    long r1 = sc3(SYS_MPROTECT, addr, 4096, PROT_READ);
    if (r1 != 0) {
        sc2(SYS_MUNMAP, addr, 8192);
        return fail_val("mprotect PROT_READ", r1);
    }
    if (*p != 0x12345678u) {
        sc2(SYS_MUNMAP, addr, 8192);
        return fail("read after mprotect PROT_READ");
    }

    /* Verify PROT_READ actually rejects writes with SIGSEGV. */
    long wpid = sc0(SYS_FORK);
    if (wpid < 0) {
        sc2(SYS_MUNMAP, addr, 8192);
        return fail_val("fork for PROT_READ write check", wpid);
    }
    if (wpid == 0) {
        *p = 0xDEADBEEFu;
        sc1(SYS_EXIT_GROUP, 0);
        __builtin_unreachable();
    }
    int wstatus = 0;
    if (sc4(SYS_WAIT4, wpid, (long)&wstatus, 0, 0) != wpid
        || !WIFSIGNALED(wstatus) || WTERMSIG(wstatus) != SIGSEGV) {
        sc2(SYS_MUNMAP, addr, 8192);
        return fail_val("PROT_READ write did not trap SIGSEGV", wstatus);
    }

    long r2 = sc3(SYS_MPROTECT, addr, 4096, PROT_READ | PROT_WRITE);
    if (r2 != 0) {
        sc2(SYS_MUNMAP, addr, 8192);
        return fail_val("mprotect PROT_RW", r2);
    }
    *p = 0xCAFEBABEu;
    if (*p != 0xCAFEBABEu) {
        sc2(SYS_MUNMAP, addr, 8192);
        return fail("write after restore RW");
    }

    long u = sc2(SYS_MUNMAP, addr, 8192);
    if (u != 0) return fail_val("munmap", u);

    /* Verify munmap actually unmapped the region (read traps SIGSEGV). */
    long rpid = sc0(SYS_FORK);
    if (rpid < 0) return fail_val("fork for munmap read check", rpid);
    if (rpid == 0) {
        volatile u32 v = *p;
        (void)v;
        sc1(SYS_EXIT_GROUP, 0);
        __builtin_unreachable();
    }
    int rstatus = 0;
    if (sc4(SYS_WAIT4, rpid, (long)&rstatus, 0, 0) != rpid
        || !WIFSIGNALED(rstatus) || WTERMSIG(rstatus) != SIGSEGV) {
        return fail_val("munmap read did not trap SIGSEGV", rstatus);
    }
    return 0;
}

static int case_mm_brk(void) {
    long cur = sc1(SYS_BRK, 0);
    if (cur <= 0) return fail_val("brk(0)", cur);
    long grown = sc1(SYS_BRK, cur + 8192);
    if (grown < cur + 8192) return fail_val("brk grow", grown);
    volatile u8 *p = (volatile u8 *)cur;
    if (p[0] != 0 || p[4095] != 0 || p[4096] != 0 || p[8191] != 0) {
        (void)sc1(SYS_BRK, cur);
        return fail("brk extended pages not demand-zeroed");
    }
    p[0] = 0x33;
    p[4096] = 0x77;
    if (p[0] != 0x33 || p[4096] != 0x77) {
        (void)sc1(SYS_BRK, cur);
        return fail("brk memory mismatch");
    }
    long shrunk = sc1(SYS_BRK, cur);
    if (shrunk != cur) return fail_val("brk shrink", shrunk);
    return 0;
}

#define HEAP_TAKERS 56
#define TAKE_AT_MOST 900

/* Maps and opens a file until the kernel has no memory left for that, reports the last result and
 * waits for the end. */
static void __attribute__((noreturn)) take_kernel_memory(long report_fd) {
    const char *path = "/bin/echo_exit";
    int ends[2];
    /* All pipes and terminals that there can be take about half of the memory in few calls. */
    while (sc2(SYS_PIPE2, (long)ends, 0) == 0) {}
    while (sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/ptmx", O_RDWR, 0) >= 0) {}
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDONLY, 0);
    long r = fd;
    for (int i = 0; i < TAKE_AT_MOST && r >= 0; i++) {
        r = sc6(SYS_MMAP, 0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    }
    r = fd;
    for (int i = 0; i < TAKE_AT_MOST && r >= 0; i++) {
        r = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDONLY, 0);
    }
    (void)sc3(SYS_WRITE, report_fd, (long)&r, sizeof(r));
    for (;;) (void)sc0(SYS_PAUSE);
}

/* `map` is a mapping of one page from before. */
static int full_heap_checks(long map) {
    long fds[16], r = 0;
    int count = 0;
    /* There may be room for a few. */
    while (count < 16) {
        r = sc4(SYS_OPENAT, AT_FDCWD, (long)"/bin/echo_exit", O_RDONLY, 0);
        if (r < 0) break;
        fds[count++] = r;
    }
    if (r != -ENOMEM) return fail_val("open with a full heap", r);
    while (count > 0) {
        r = sc1(SYS_CLOSE, fds[--count]);
        if (r != 0) return fail_val("close with a full heap", r);
    }
    struct linux_stat st;
    r = sc4(SYS_NEWFSTATAT, AT_FDCWD, (long)"/bin/echo_exit", (long)&st, 0);
    if (r != 0) return fail_val("stat with a full heap", r);
    long end = sc1(SYS_BRK, 0);
    r = sc1(SYS_BRK, end + 4096);
    if (r != end && r != end + 4096) return fail_val("brk with a full heap", r);
    if (r != end) (void)sc1(SYS_BRK, end);
    r = sc2(SYS_MUNMAP, map, 4096);
    if (r != 0) return fail_val("munmap with a full heap", r);
    return 0;
}

/* What all processes have mapped and open needs more memory than the kernel has. */
static int case_mm_full_kernel_heap(void) {
    int report[2];
    long pids[HEAP_TAKERS], last = 0;
    int count = 0;
    long r = sc2(SYS_PIPE2, (long)report, 0);
    if (r != 0) return fail_val("pipe2", r);
    long map = sc6(SYS_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    while (count < HEAP_TAKERS && last >= 0) {
        long pid = sc0(SYS_FORK);
        if (pid == 0) take_kernel_memory(report[1]);
        if (pid < 0) {
            last = pid;
            break;
        }
        pids[count++] = pid;
        r = sc3(SYS_READ, report[0], (long)&last, sizeof(last));
        if (r != sizeof(last)) break;
    }
    int rc = last == -ENOMEM ? full_heap_checks(map) : fail_val("fill the heap", last);
    for (int i = 0; i < count; i++) {
        (void)sc2(SYS_KILL, pids[i], SIGKILL);
        r = sc4(SYS_WAIT4, pids[i], 0, 0, 0);
        if (rc == 0 && r != pids[i]) rc = fail_val("wait4", r);
    }
    (void)sc1(SYS_CLOSE, report[0]);
    (void)sc1(SYS_CLOSE, report[1]);
    if (rc != 0) return rc;
    /* Everything works again. */
    int status = run_echo("/bin/echo_exit", "skyuos");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 73) return fail_val("program", status);
    return 0;
}

/* ============================================================================
 * 3. Descriptors, pipes, eventfd & epoll tests
 * ============================================================================ */

static int case_ipc_dup_and_fcntl(void) {
    int pfd[2] = { -1, -1 };
    long d1 = -1, d2 = -1, d3 = -1, d4 = -1;
    int rc = -1;
    if (sc2(SYS_PIPE2, (long)pfd, 0) != 0) return fail("pipe2");

    d1 = sc1(SYS_DUP, pfd[0]);
    if (d1 < 0) { fail_val("dup", d1); goto out; }
    d2 = sc2(SYS_DUP2, d1, d1 + 10);
    if (d2 != d1 + 10) { fail_val("dup2", d2); goto out; }
    d3 = sc3(SYS_DUP3, d2, d2 + 1, O_CLOEXEC);
    if (d3 != d2 + 1) { fail_val("dup3", d3); goto out; }
    long same = sc3(SYS_DUP3, d3, d3, O_CLOEXEC);
    if (same != -EINVAL) { fail_val("dup3 same fd expected -EINVAL", same); goto out; }

    if (sc3(SYS_FCNTL, d3, F_GETFD, 0) != FD_CLOEXEC) { fail("dup3 FD_CLOEXEC not set"); goto out; }
    if (sc3(SYS_FCNTL, d2, F_SETFD, FD_CLOEXEC) != 0) { fail("fcntl F_SETFD"); goto out; }
    if (sc3(SYS_FCNTL, d2, F_GETFD, 0) != FD_CLOEXEC) { fail("fcntl F_GETFD mismatch"); goto out; }

    long fl = sc3(SYS_FCNTL, d2, F_GETFL, 0);
    if (fl < 0) { fail_val("fcntl F_GETFL", fl); goto out; }
    if (sc3(SYS_FCNTL, d2, F_SETFL, fl | O_NONBLOCK) != 0) { fail("fcntl F_SETFL"); goto out; }
    if ((sc3(SYS_FCNTL, d2, F_GETFL, 0) & O_NONBLOCK) == 0) { fail("O_NONBLOCK missing"); goto out; }

    d4 = sc3(SYS_FCNTL, pfd[0], F_DUPFD_CLOEXEC, 20);
    if (d4 < 20 || sc3(SYS_FCNTL, d4, F_GETFD, 0) != FD_CLOEXEC) {
        fail_val("F_DUPFD_CLOEXEC", d4);
        goto out;
    }
    rc = 0;
out:
    if (d4 >= 0) sc1(SYS_CLOSE, d4);
    if (d3 >= 0) sc1(SYS_CLOSE, d3);
    if (d2 >= 0) sc1(SYS_CLOSE, d2);
    if (d1 >= 0) sc1(SYS_CLOSE, d1);
    if (pfd[0] >= 0) sc1(SYS_CLOSE, pfd[0]);
    if (pfd[1] >= 0) sc1(SYS_CLOSE, pfd[1]);
    return rc;
}

static int case_ipc_pipe2(void) {
    int pfd[2];
    long r = sc2(SYS_PIPE2, (long)pfd, O_NONBLOCK | O_CLOEXEC);
    if (r != 0) return fail_val("pipe2", r);

    char buf[16];
    long e1 = sc3(SYS_READ, pfd[0], (long)buf, sizeof(buf));
    if (e1 != -EAGAIN) {
        sc1(SYS_CLOSE, pfd[0]);
        sc1(SYS_CLOSE, pfd[1]);
        return fail_val("expected -EAGAIN on empty O_NONBLOCK pipe", e1);
    }

    if (sc3(SYS_WRITE, pfd[1], (long)"pipe-ok", 7) != 7) {
        sc1(SYS_CLOSE, pfd[0]);
        sc1(SYS_CLOSE, pfd[1]);
        return fail("pipe write");
    }
    memset(buf, 0, sizeof(buf));
    long n = sc3(SYS_READ, pfd[0], (long)buf, sizeof(buf));
    if (n != 7 || c_memcmp(buf, "pipe-ok", 7) != 0) {
        sc1(SYS_CLOSE, pfd[0]);
        sc1(SYS_CLOSE, pfd[1]);
        return fail_val("pipe read mismatch", n);
    }

    sc1(SYS_CLOSE, pfd[1]);
    long eof = sc3(SYS_READ, pfd[0], (long)buf, sizeof(buf));
    sc1(SYS_CLOSE, pfd[0]);
    if (eof != 0) return fail_val("expected EOF (0) on closed write end", eof);

    /* `yes | head -1`: SIGPIPE ends a program that writes more than anyone reads. */
    if (sc2(SYS_PIPE2, (long)pfd, O_CLOEXEC) != 0) return fail("pipe2 for SIGPIPE");
    sc1(SYS_CLOSE, pfd[0]);
    long pid = sc0(SYS_FORK);
    if (pid == 0) {
        sc3(SYS_WRITE, pfd[1], (long)"y\n", 2);
        sc1(SYS_EXIT_GROUP, 1);
    }
    sc1(SYS_CLOSE, pfd[1]);
    int status = 0;
    if (sc4(SYS_WAIT4, pid, (long)&status, 0, 0) != pid) return fail("wait4 for the writer");
    if (status != SIGPIPE) return fail_val("expected SIGPIPE without a reader", status);
    return 0;
}

static int case_ipc_eventfd2(void) {
    long efd = sc2(SYS_EVENTFD2, 0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return fail_val("eventfd2", efd);

    u64 v = 0;
    if (sc3(SYS_READ, efd, (long)&v, 8) != -EAGAIN) {
        sc1(SYS_CLOSE, efd);
        return fail("expected -EAGAIN on zero eventfd");
    }
    u64 add = 5;
    if (sc3(SYS_WRITE, efd, (long)&add, 8) != 8) {
        sc1(SYS_CLOSE, efd);
        return fail("eventfd write");
    }
    if (sc3(SYS_READ, efd, (long)&v, 8) != 8 || v != 5) {
        sc1(SYS_CLOSE, efd);
        return fail_val("eventfd read mismatch", (long)v);
    }
    if (sc3(SYS_READ, efd, (long)&v, 8) != -EAGAIN) {
        sc1(SYS_CLOSE, efd);
        return fail("expected -EAGAIN after drain");
    }
    sc1(SYS_CLOSE, efd);

    long sfd = sc2(SYS_EVENTFD2, 2, EFD_NONBLOCK | EFD_SEMAPHORE);
    if (sfd < 0) return fail_val("eventfd2 semaphore", sfd);
    u64 s1 = 0, s2 = 0;
    int rc = -1;
    if (sc3(SYS_READ, sfd, (long)&s1, 8) != 8 || s1 != 1) { fail("semaphore read 1"); goto out; }
    if (sc3(SYS_READ, sfd, (long)&s2, 8) != 8 || s2 != 1) { fail("semaphore read 2"); goto out; }
    if (sc3(SYS_READ, sfd, (long)&s2, 8) != -EAGAIN) { fail("semaphore expected -EAGAIN"); goto out; }
    rc = 0;
out:
    sc1(SYS_CLOSE, sfd);
    return rc;
}

static int case_ipc_epoll(void) {
    long epfd = -1, efd = -1;
    int pfd[2] = { -1, -1 };
    int rc = -1;

    epfd = sc1(SYS_EPOLL_CREATE1, EPOLL_CLOEXEC);
    if (epfd < 0) return fail_val("epoll_create1", epfd);

    if (sc2(SYS_PIPE2, (long)pfd, O_NONBLOCK | O_CLOEXEC) != 0) {
        fail("pipe2");
        goto out;
    }
    efd = sc2(SYS_EVENTFD2, 0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) { fail_val("eventfd2", efd); goto out; }

    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data = 0x1111ULL;
    if (sc4(SYS_EPOLL_CTL, epfd, EPOLL_CTL_ADD, pfd[0], (long)&ev) != 0) {
        fail("epoll_ctl ADD pipe read");
        goto out;
    }
    ev.events = EPOLLOUT;
    ev.data = 0x2222ULL;
    if (sc4(SYS_EPOLL_CTL, epfd, EPOLL_CTL_ADD, pfd[1], (long)&ev) != 0) {
        fail("epoll_ctl ADD pipe write");
        goto out;
    }
    ev.events = EPOLLIN;
    ev.data = 0x3333ULL;
    if (sc4(SYS_EPOLL_CTL, epfd, EPOLL_CTL_ADD, efd, (long)&ev) != 0) {
        fail("epoll_ctl ADD eventfd");
        goto out;
    }

    /* Pipe write end should be EPOLLOUT immediately. */
    struct epoll_event out[4];
    long n = sc4(SYS_EPOLL_WAIT, epfd, (long)out, 4, 0);
    if (n != 1 || out[0].data != 0x2222ULL || (out[0].events & EPOLLOUT) == 0) {
        fail_val("expected pipe write EPOLLOUT", n);
        goto out;
    }

    /* Trigger pipe read + eventfd read and verify via epoll_pwait. */
    if (sc3(SYS_WRITE, pfd[1], (long)"Z", 1) != 1) { fail("pipe write"); goto out; }
    u64 one = 1;
    if (sc3(SYS_WRITE, efd, (long)&one, 8) != 8) { fail("eventfd write"); goto out; }
    u64 sigmask = 0;
    n = sc6(SYS_EPOLL_PWAIT, epfd, (long)out, 4, 0, (long)&sigmask, 8);
    int saw_pw = 0, saw_pr = 0, saw_ef = 0;
    for (long i = 0; i < n; i++) {
        if (out[i].data == 0x1111ULL && (out[i].events & EPOLLIN)) saw_pr = 1;
        if (out[i].data == 0x2222ULL && (out[i].events & EPOLLOUT)) saw_pw = 1;
        if (out[i].data == 0x3333ULL && (out[i].events & EPOLLIN)) saw_ef = 1;
    }
    if (!saw_pr || !saw_pw || !saw_ef) { fail_val("epoll_pwait missing events", n); goto out; }

    /* Remove write end, drain read end, close write end -> expect EPOLLHUP. */
    if (sc4(SYS_EPOLL_CTL, epfd, EPOLL_CTL_DEL, pfd[1], 0) != 0) {
        fail("epoll_ctl DEL");
        goto out;
    }
    u64 tmp = 0;
    if (sc3(SYS_READ, efd, (long)&tmp, 8) != 8) { fail("eventfd drain"); goto out; }
    char ch = 0;
    if (sc3(SYS_READ, pfd[0], (long)&ch, 1) != 1) { fail("pipe drain"); goto out; }
    sc1(SYS_CLOSE, pfd[1]);
    pfd[1] = -1;

    n = sc4(SYS_EPOLL_WAIT, epfd, (long)out, 4, 0);
    if (n != 1 || out[0].data != 0x1111ULL || (out[0].events & EPOLLHUP) == 0) {
        fail_val("expected EPOLLHUP on closed pipe", n);
        goto out;
    }
    rc = 0;
out:
    if (efd >= 0) sc1(SYS_CLOSE, efd);
    if (pfd[0] >= 0) sc1(SYS_CLOSE, pfd[0]);
    if (pfd[1] >= 0) sc1(SYS_CLOSE, pfd[1]);
    if (epfd >= 0) sc1(SYS_CLOSE, epfd);
    return rc;
}

/* Reads from the terminal until `want` arrives, as `expect` does. Returns 0 if it does. */
static long expect(long master, const char *want) {
    char seen[256];
    size_t have = 0, len = c_strlen(want);
    for (;;) {
        for (size_t i = 0; i + len <= have; i++) {
            if (c_memcmp(seen + i, want, len) == 0) return 0;
        }
        struct pollfd p = { (i32)master, POLLIN, 0 };
        long r = sc3(SYS_POLL, (long)&p, 1, 60000);
        if (r != 1) return r < 0 ? r : -ETIMEDOUT;
        if (have == sizeof(seen)) return -EINVAL;
        r = sc3(SYS_READ, master, (long)(seen + have), (long)(sizeof(seen) - have));
        if (r <= 0) return r < 0 ? r : -EINVAL;
        have += (size_t)r;
    }
}

/* Reads a line and answers. Then Ctrl-C ends it. */
static void __attribute__((noreturn)) pty_job(long tty) {
    char line[64];
    long n = sc3(SYS_READ, tty, (long)line, sizeof(line));
    if (n > 0) {
        (void)sc3(SYS_WRITE, tty, (long)"got ", 4);
        (void)sc3(SYS_WRITE, tty, (long)line, n);
    }
    (void)sc3(SYS_READ, tty, (long)line, sizeof(line));
    sc1(SYS_EXIT_GROUP, 1);
    __builtin_unreachable();
}

/* Runs a job in the background and then in the foreground, as a shell does. Returns the number of
 * the step that failed. */
static int pty_shell(const char *path) {
    long self = sc0(SYS_GETPID);
    if (sc0(SYS_SETSID) != self) return 1;
    long tty = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDWR, 0);
    if (tty < 0) return 2;
    i32 group = 0;
    if (sc3(SYS_IOCTL, tty, TIOCGPGRP, (long)&group) != 0 || group != self) return 3;
    u16 size[4] = { 0 };
    if (sc3(SYS_IOCTL, tty, TIOCGWINSZ, (long)size) != 0 || size[0] != 30) return 4;

    long job = sc0(SYS_FORK);
    if (job == 0) {
        (void)sc2(SYS_SETPGID, 0, 0);
        pty_job(tty);
    }
    if (job < 0) return 5;
    (void)sc2(SYS_SETPGID, job, job);
    int status = 0;
    long r = sc4(SYS_WAIT4, job, (long)&status, WUNTRACED, 0);
    if (r != job || status != (SIGTTIN << 8 | 0x7f)) return 6;

    /* `fg` */
    group = (i32)job;
    if (sc3(SYS_IOCTL, tty, TIOCSPGRP, (long)&group) != 0) return 7;
    if (sc2(SYS_KILL, -job, SIGCONT) != 0) return 8;
    r = sc4(SYS_WAIT4, job, (long)&status, WUNTRACED, 0);
    if (r != job || status != SIGINT) return 9;

    /* The shell is in the background now, and may still take the terminal back. */
    u64 blocked = 1ULL << (SIGTTOU - 1);
    if (sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, (long)&blocked, 0, 8) != 0) return 10;
    group = (i32)self;
    if (sc3(SYS_IOCTL, tty, TIOCSPGRP, (long)&group) != 0) return 11;

    /* `cfmakeraw`, as editors do. The flags of `struct termios` come first. */
    u32 settings[16];
    if (sc3(SYS_IOCTL, tty, TCGETS, (long)settings) != 0) return 12;
    settings[0] = settings[1] = settings[3] = 0;
    if (sc3(SYS_IOCTL, tty, TCSETS, (long)settings) != 0) return 13;
    if (sc3(SYS_WRITE, tty, (long)"raw\n", 4) != 4) return 14;
    char keys[2] = { 0 };
    for (int i = 0; i < 2; i++) {
        if (sc3(SYS_READ, tty, (long)&keys[i], 1) != 1) return 15;
    }
    if (keys[0] != 3 || keys[1] != '\r') return 16;
    return sc3(SYS_WRITE, tty, (long)"bye", 3) == 3 ? 0 : 17;
}

static int pty_checks(long master) {
    i32 locked = 0;
    u32 index = 0;
    long r = sc3(SYS_IOCTL, master, TIOCSPTLCK, (long)&locked);
    if (r != 0) return fail_val("TIOCSPTLCK", r);
    r = sc3(SYS_IOCTL, master, TIOCGPTN, (long)&index);
    if (r != 0 || index > 9) return fail_val("TIOCGPTN", r);
    char path[] = "/dev/pts/0";
    path[9] = (char)('0' + index);
    u16 size[4] = { 30, 100, 0, 0 };
    r = sc3(SYS_IOCTL, master, TIOCSWINSZ, (long)size);
    if (r != 0) return fail_val("TIOCSWINSZ", r);

    /* Backspace corrects the line, which waits for the job. */
    r = sc3(SYS_WRITE, master, (long)"helo\177lo\r", 8);
    if (r != 8) return fail_val("write", r);
    long shell = sc0(SYS_FORK);
    if (shell < 0) return fail_val("fork", shell);
    if (shell == 0) {
        sc1(SYS_CLOSE, master);
        sc1(SYS_EXIT_GROUP, pty_shell(path));
        __builtin_unreachable();
    }
    const char *failed = NULL;
    if ((r = expect(master, "helo\b \blo\r\n")) != 0) failed = "echo";
    else if ((r = expect(master, "got hello\r\n")) != 0) failed = "answer";
    else if ((r = sc3(SYS_WRITE, master, (long)"\003", 1)) != 1) failed = "write ^C";
    else if ((r = expect(master, "raw\n")) != 0) failed = "raw mode";
    else if ((r = sc3(SYS_WRITE, master, (long)"\003\r", 2)) != 2) failed = "write keys";
    else if ((r = expect(master, "bye")) != 0) failed = "end";
    /* The shell was the last one with the other end open. */
    else if ((r = expect(master, "more")) != -EIO) failed = "read after the end";
    if (failed) (void)sc2(SYS_KILL, shell, SIGKILL);
    int status = 0;
    long waited = sc4(SYS_WAIT4, shell, (long)&status, 0, 0);
    if (waited != shell) return fail_val("wait4", waited);
    if (WIFEXITED(status) && status != 0) return fail_val("shell step", WEXITSTATUS(status));
    return failed ? fail_val(failed, r) : 0;
}

/* Opens as many terminals as there can be, and fills all of their buffers. The kernel has little
 * memory, and must not run out of it. */
static int pty_buffers(void) {
    static char keys[4096];
    long masters[64], slaves[64];
    int count = 0;
    int rc = 0;
    const int flags = O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK;
    for (;;) {
        long master = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/ptmx", flags, 0);
        if (master < 0 || count == 64) {
            if (master != -ENOSPC) rc = fail_val("expected -ENOSPC for one more", master);
            break;
        }
        i32 locked = 0;
        (void)sc3(SYS_IOCTL, master, TIOCSPTLCK, (long)&locked);
        long slave = sc3(SYS_IOCTL, master, TIOCGPTPEER, flags);
        masters[count] = master;
        slaves[count++] = slave;
        if (slave < 0) {
            rc = fail_val("TIOCGPTPEER", slave);
            break;
        }
        /* Ctrl-C, a long line that Ctrl-R shows again until its echo has no room left, and many
         * short lines. */
        const struct {
            char key;
            int times;
        } typed[] = {
            { 3, 100 }, { 'a', 3000 }, { 022, 3 }, { 025, 1 }, { '\n', 4096 }, { '\n', 4096 },
        };
        for (size_t i = 0; i < sizeof(typed) / sizeof(typed[0]); i++) {
            memset(keys, typed[i].key, (size_t)typed[i].times);
            (void)sc3(SYS_WRITE, master, (long)keys, typed[i].times);
            (void)sc3(SYS_WRITE, slave, (long)keys, typed[i].times);
        }
    }
    while (count-- > 0) {
        sc1(SYS_CLOSE, slaves[count]);
        sc1(SYS_CLOSE, masters[count]);
    }
    return rc;
}

static int case_ipc_pty(void) {
    long master = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC, 0);
    if (master < 0) return fail_val("open /dev/ptmx", master);
    int rc = pty_checks(master);
    sc1(SYS_CLOSE, master);
    return rc ? rc : pty_buffers();
}

/* ============================================================================
 * 4. Processes, threads (clone3 + futex), execve & signals tests
 * ============================================================================ */

#define AF_UNIX     1
#define SOCK_STREAM 1
#define SOCK_DGRAM  2
#define SOL_SOCKET  1
#define MSG_DONTWAIT 0x40
#define SO_PEERCRED 17
#define SCM_RIGHTS  1

struct sockaddr_un {
    u16 family;
    char path[108];
};

struct msghdr {
    void *name;
    u32 namelen, pad0;
    struct iovec *iov;
    size_t iovlen;
    void *control;
    size_t controllen;
    u32 flags, pad1;
};

struct fd_message {
    size_t len;
    i32 level, type, fd, pad;
};

/* Returns a socket of `type`, bound to `path` if that is not NULL. */
static long unix_socket(int type, const char *path) {
    long fd = sc3(SYS_SOCKET, AF_UNIX, type | O_CLOEXEC, 0);
    struct sockaddr_un addr = {.family = AF_UNIX};
    if (path == NULL || fd < 0) return fd;
    memcpy(addr.path, path, c_strlen(path));
    long r = sc3(SYS_BIND, fd, (long)&addr, sizeof(addr));
    if (r < 0) sc1(SYS_CLOSE, fd);
    return r < 0 ? r : fd;
}

static long unix_connect(long fd, const char *path) {
    struct sockaddr_un addr = {.family = AF_UNIX};
    memcpy(addr.path, path, c_strlen(path));
    return sc3(SYS_CONNECT, fd, (long)&addr, sizeof(addr));
}

/* Sends one byte with `fd`, or receives one. Returns the descriptor. */
static long pass_fd(long sock, long fd) {
    char byte = '!';
    struct iovec iov = {&byte, 1};
    struct fd_message m = {20, SOL_SOCKET, SCM_RIGHTS, (i32)fd, 0};
    struct msghdr msg = {.iov = &iov, .iovlen = 1, .control = &m, .controllen = sizeof(m)};
    long r = sc3(fd < 0 ? SYS_RECVMSG : SYS_SENDMSG, sock, (long)&msg, 0);
    if (r != 1) return r < 0 ? r : -EIO;
    return m.len == 20 && m.type == SCM_RIGHTS ? m.fd : -EINVAL;
}

/* A program that shows its output with the help of a server: `tmux attach`. */
static int unix_client(void) {
    int out[2];
    char buf[16] = {0};
    long sock = unix_socket(SOCK_STREAM, NULL);
    if (sc2(SYS_PIPE2, (long)out, O_CLOEXEC) != 0) return 1;
    if (unix_connect(sock, "server.sock") != 0) return 2;
    if (sc3(SYS_WRITE, sock, (long)"attach", 6) != 6) return 3;
    if (pass_fd(sock, out[1]) != out[1]) return 4;
    sc1(SYS_CLOSE, out[1]);
    /* The end comes when the server has closed its descriptor too. */
    if (sc3(SYS_READ, out[0], (long)buf, sizeof(buf)) != 5) return 5;
    if (c_memcmp(buf, "hello", 5) != 0) return 6;
    if (sc3(SYS_READ, out[0], (long)buf, sizeof(buf)) != 0) return 7;
    if (sc3(SYS_READ, sock, (long)buf, sizeof(buf)) != 0) return 8;
    return 0;
}

static int unix_server(long server, long client) {
    char buf[16] = {0};
    i32 cred[3] = {0};
    u32 len = sizeof(cred);
    long conn = sc4(SYS_ACCEPT4, server, 0, 0, O_CLOEXEC);
    if (conn < 0) return fail_val("accept4", conn);
    long r = sc5(SYS_GETSOCKOPT, conn, SOL_SOCKET, SO_PEERCRED, (long)cred, (long)&len);
    if (r != 0 || cred[0] != client) return fail_val("SO_PEERCRED", cred[0]);
    r = sc3(SYS_READ, conn, (long)buf, 6);
    if (r != 6 || c_memcmp(buf, "attach", 6) != 0) return fail_val("read from the client", r);
    long fd = pass_fd(conn, -1);
    if (fd < 0) return fail_val("SCM_RIGHTS", fd);
    if (sc3(SYS_WRITE, fd, (long)"hello", 5) != 5) return fail("write to the passed descriptor");
    sc1(SYS_CLOSE, fd);
    sc1(SYS_CLOSE, conn);
    int status = -1;
    if (sc4(SYS_WAIT4, client, (long)&status, 0, 0) != client) return fail("wait4");
    if (status != 0) return fail_val("the client failed", status >> 8);
    return 0;
}

static int unix_datagrams(void) {
    long one = unix_socket(SOCK_DGRAM, "one.sock"), two = unix_socket(SOCK_DGRAM, "two.sock");
    struct sockaddr_un from = {0};
    u32 len = sizeof(from);
    char buf[16];
    if (one < 0 || two < 0) return fail("bind for datagrams");
    long r = unix_connect(one, "two.sock");
    if (r != 0) return fail_val("connect for datagrams", r);
    if (sc3(SYS_WRITE, one, (long)"first", 5) != 5) return fail("first datagram");
    if (sc3(SYS_WRITE, one, (long)"2nd", 3) != 3) return fail("second datagram");
    /* What doesn't fit is lost, and the next one starts at its own start. */
    r = sc6(SYS_RECVFROM, two, (long)buf, 2, 0, (long)&from, (long)&len);
    if (r != 2 || !c_streq(from.path, "one.sock")) return fail_val("sender of a datagram", r);
    r = sc3(SYS_READ, two, (long)buf, sizeof(buf));
    if (r != 3 || c_memcmp(buf, "2nd", 3) != 0) return fail_val("end of a datagram", r);
    r = sc6(SYS_SENDTO, two, (long)"x", 1, 0, (long)&from, len);
    if (r != 1) return fail_val("sendto the sender", r);
    sc1(SYS_CLOSE, one);
    sc1(SYS_CLOSE, two);
    return 0;
}

/* Makes many processes run `nr` with a message. All but `waiting` of them fail because too many
 * files are on their way, and these wait until a signal ends them. */
static int unix_waiting(long nr, long fd, const struct msghdr *msg, int waiting) {
    enum { CALLERS = 60 };
    long pids[CALLERS];
    for (int i = 0; i < CALLERS; i++) {
        pids[i] = sc0(SYS_FORK);
        if (pids[i] < 0) return fail_val("fork of a waiting process", pids[i]);
        if (pids[i] == 0) {
            long r = sc3(nr, fd, (long)msg, 0);
            sc1(SYS_EXIT_GROUP, r == -ETOOMANYREFS ? 7 : 1);
        }
    }
    /* Each of them gets to its call. */
    for (int i = 0; i < 10 * CALLERS; i++) sc0(SYS_SCHED_YIELD);
    int status;
    for (int left = CALLERS; left > 0; left--) {
        for (int i = 0; left == waiting && i < CALLERS; i++) {
            if (pids[i] != 0) sc2(SYS_KILL, pids[i], SIGKILL);
        }
        long pid = sc4(SYS_WAIT4, -1, (long)&status, 0, 0);
        for (int i = 0; i < CALLERS; i++) {
            if (pids[i] == pid) pids[i] = 0;
        }
        if (status != (left > waiting ? 7 << 8 : SIGKILL)) {
            return fail_val("status of a waiting process", status);
        }
    }
    return 0;
}

/* Many processes wait to send or receive. The kernel has little memory, and must not run out of
 * it. */
static int unix_waiting_calls(void) {
    enum { FILES = 253, PARTS = 1024 };
    static char page[4096];
    static struct iovec iov[PARTS];
    static struct {
        size_t len;
        i32 level, type, fds[FILES + 1];
    } files = {.len = 16 + 4 * FILES, .level = SOL_SOCKET, .type = SCM_RIGHTS};
    i32 pair[2];
    long r = sc4(SYS_SOCKETPAIR, AF_UNIX, SOCK_STREAM | O_CLOEXEC, 0, (long)pair);
    if (r != 0) return fail_val("socketpair", r);
    do {
        r = sc6(SYS_SENDTO, pair[0], (long)page, sizeof(page), MSG_DONTWAIT, 0, 0);
    } while (r > 0);
    if (r != -EAGAIN) return fail_val("sendto a full socket", r);
    for (int i = 0; i < FILES; i++) files.fds[i] = pair[1];
    for (int i = 0; i < PARTS; i++) iov[i] = (struct iovec){&page[i], 1};
    struct msghdr msg = {
        .iov = iov, .iovlen = PARTS, .control = &files, .controllen = sizeof(files)
    };
    if (unix_waiting(SYS_SENDMSG, pair[0], &msg, 4) != 0) return fail("sendmsg with files");
    msg.controllen = 0;
    if (unix_waiting(SYS_SENDMSG, pair[0], &msg, 60) != 0) return fail("sendmsg");
    if (unix_waiting(SYS_RECVMSG, pair[0], &msg, 60) != 0) return fail("recvmsg");
    sc1(SYS_CLOSE, pair[0]);
    sc1(SYS_CLOSE, pair[1]);
    return 0;
}

static int unix_socket_checks(void) {
    long server = unix_socket(SOCK_STREAM, "server.sock");
    if (server < 0) return fail_val("bind", server);
    long r = unix_socket(SOCK_STREAM, "server.sock");
    if (r != -EADDRINUSE) return fail_val("bind to a name in use", r);
    struct linux_statx st = {0};
    r = sc5(SYS_STATX, AT_FDCWD, (long)"server.sock", 0, STATX_BASIC_STATS, (long)&st);
    if (r != 0 || (st.stx_mode & S_IFMT) != S_IFSOCK) return fail_val("type of the file", st.stx_mode);
    r = sc4(SYS_OPENAT, AT_FDCWD, (long)"server.sock", O_RDWR, 0);
    if (r != -ENXIO) return fail_val("open of a socket", r);
    long sock = unix_socket(SOCK_STREAM, NULL);
    r = unix_connect(sock, "server.sock");
    if (r != -ECONNREFUSED) return fail_val("connect before listen", r);
    if (sc2(SYS_LISTEN, server, 4) != 0) return fail("listen");
    long pid = sc0(SYS_FORK);
    if (pid == 0) sc1(SYS_EXIT_GROUP, unix_client());
    if (unix_server(server, pid) != 0) return -1;
    sc1(SYS_CLOSE, server);
    r = unix_connect(sock, "server.sock");
    if (r != -ECONNREFUSED) return fail_val("connect to a closed server", r);
    sc1(SYS_CLOSE, sock);
    if (unix_datagrams() != 0) return -1;
    return unix_waiting_calls();
}

static int case_ipc_unix_socket(void) {
    static const char *names[] = {"server.sock", "one.sock", "two.sock"};
    int rc = unix_socket_checks();
    for (int i = 0; i < 3; i++) sc3(SYS_UNLINKAT, AT_FDCWD, (long)names[i], 0);
    return rc;
}

#define AF_INET          2
#define SOL_IP           0
#define IP_RECVERR       11
#define MSG_NOSIGNAL     0x4000
#define MSG_WAITFORONE   0x10000

struct sockaddr_in {
    u16 family, port;
    u32 addr;
    u64 zero;
};

struct mmsghdr {
    struct msghdr hdr;
    u32 len, pad;
};

/* Up to four messages, with an address and 16 bytes each. */
struct batch {
    struct mmsghdr msgs[4];
    struct iovec iov[4];
    struct sockaddr_in addr[4];
    char data[4][16];
};

static void batch_init(struct batch *b) {
    memset(b, 0, sizeof(*b));
    for (int i = 0; i < 4; i++) {
        b->iov[i] = (struct iovec){b->data[i], sizeof(b->data[i])};
        b->msgs[i].hdr = (struct msghdr){
            .name = &b->addr[i], .namelen = sizeof(b->addr[i]), .iov = &b->iov[i], .iovlen = 1};
    }
}

/* Answers two queries. */
static int name_server(long sock) {
    static struct batch b;
    for (long done = 0; done < 2;) {
        batch_init(&b);
        long n = sc5(SYS_RECVMMSG, sock, (long)b.msgs, 4, MSG_WAITFORONE, 0);
        if (n < 1 || done + n > 2) return 1;
        for (long i = 0; i < n; i++) {
            if (b.msgs[i].len != 2 || b.data[i][0] != 'q') return 2;
            b.data[i][0] = 'a';
            b.iov[i].iov_len = 2;
        }
        if (sc4(SYS_SENDMMSG, sock, (long)b.msgs, n, 0) != n) return 3;
        done += n;
    }
    return 0;
}

/* Asks for two records at once, as getaddrinfo() of glibc does. */
static int resolve(const struct sockaddr_in *server) {
    static struct batch b;
    int on = 1, seen = 0;
    char buf[16];
    long sock = sc3(SYS_SOCKET, AF_INET, SOCK_DGRAM | O_CLOEXEC | O_NONBLOCK, 0);
    long r = sc5(SYS_SETSOCKOPT, sock, SOL_IP, IP_RECVERR, (long)&on, sizeof(on));
    if (r != 0) return fail_val("IP_RECVERR", r);
    r = sc3(SYS_CONNECT, sock, (long)server, sizeof(*server));
    if (r != 0) return fail_val("connect", r);
    batch_init(&b);
    for (int i = 0; i < 2; i++) {
        b.msgs[i].hdr.name = NULL;
        b.msgs[i].hdr.namelen = 0;
        b.iov[i].iov_len = 2;
        b.data[i][0] = 'q';
        b.data[i][1] = (char)i;
    }
    r = sc4(SYS_SENDMMSG, sock, (long)b.msgs, 2, MSG_NOSIGNAL);
    if (r != 2 || b.msgs[0].len != 2 || b.msgs[1].len != 2) return fail_val("sendmmsg", r);
    while (seen != 3) {
        struct pollfd p = {(i32)sock, POLLIN, 0};
        r = sc3(SYS_POLL, (long)&p, 1, 5000);
        if (r != 1 || p.revents != POLLIN) return fail_val("poll", p.revents);
        r = sc6(SYS_RECVFROM, sock, (long)buf, sizeof(buf), 0, 0, 0);
        if (r != 2 || buf[0] != 'a' || buf[1] > 1) return fail_val("answer", r);
        seen |= 1 << buf[1];
    }
    sc1(SYS_CLOSE, sock);
    return 0;
}

static int case_ipc_udp_batch(void) {
    struct sockaddr_in addr = {.family = AF_INET, .addr = 0x0100007f};
    u32 len = sizeof(addr);
    long sock = sc3(SYS_SOCKET, AF_INET, SOCK_DGRAM | O_CLOEXEC, 0);
    long r = sc3(SYS_BIND, sock, (long)&addr, sizeof(addr));
    if (r != 0) return fail_val("bind", r);
    if (sc3(SYS_GETSOCKNAME, sock, (long)&addr, (long)&len) != 0) return fail("getsockname");
    long pid = sc0(SYS_FORK);
    if (pid == 0) sc1(SYS_EXIT_GROUP, name_server(sock));
    sc1(SYS_CLOSE, sock);
    int rc = resolve(&addr);
    int status = -1;
    if (rc != 0) sc2(SYS_KILL, pid, SIGKILL);
    if (sc4(SYS_WAIT4, pid, (long)&status, 0, 0) != pid) return fail("wait4");
    if (rc != 0) return rc;
    if (status != 0) return fail_val("the server failed", status >> 8);

    /* Nobody listens now. A connected socket gets to know with its next call. */
    char byte = 'q';
    sock = sc3(SYS_SOCKET, AF_INET, SOCK_DGRAM | O_CLOEXEC, 0);
    r = sc6(SYS_SENDTO, sock, (long)&byte, 1, 0, (long)&addr, sizeof(addr));
    if (r != 1) return fail_val("sendto without a listener", r);
    r = sc3(SYS_CONNECT, sock, (long)&addr, sizeof(addr));
    if (r == 0) r = sc3(SYS_WRITE, sock, (long)&byte, 1);
    if (r != 1) return fail_val("write without a listener", r);
    r = sc3(SYS_READ, sock, (long)&byte, 1);
    if (r != -ECONNREFUSED) return fail_val("read without a listener", r);
    sc1(SYS_CLOSE, sock);
    return 0;
}

static int case_proc_fork_cow_wait4(void) {
    /* Verify ECHILD when no children exist. */
    int st0 = 0;
    long no = sc4(SYS_WAIT4, -1, (long)&st0, WNOHANG, 0);
    if (no != -ECHILD) return fail_val("expected -ECHILD before fork", no);

    volatile u32 cow_val = 0x11223344u;
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork failed", pid);
    if (pid == 0) {
        cow_val = 0x99887766u;
        sc1(SYS_EXIT_GROUP, cow_val == 0x99887766u ? 55 : 1);
        __builtin_unreachable();
    }

    int status = 0;
    long waited = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (waited != pid) return fail_val("wait4 returned wrong pid", waited);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 55) {
        return fail_val("unexpected child exit status", status);
    }
    if (cow_val != 0x11223344u) return fail("fork CoW isolation broken");
    return 0;
}

struct thread_state {
    volatile u32 ready;
    volatile u32 child_tid;
    volatile u32 work_done;
};

static u8 g_thread_stack[16384] __attribute__((aligned(16)));
static u8 g_thread_tls[64] __attribute__((aligned(16)));

static void thread_entry(void *arg) {
    struct thread_state *ts = (struct thread_state *)arg;
    ts->work_done = 0xDEADBEEFu;
    __atomic_store_n(&ts->ready, 1, __ATOMIC_RELEASE);
    (void)sc6(SYS_FUTEX, (long)&ts->ready, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
    sc1(SYS_EXIT, 0);
    __builtin_unreachable();
}

static long raw_clone3_spawn(struct kernel_clone_args *args, void (*fn)(void *), void *arg) {
    long ret;
    register void (*r12_fn)(void *) __asm__("r12") = fn;
    register void *r13_arg __asm__("r13") = arg;
    __asm__ volatile(
        "mov %1, %%rdi\n"
        "mov %2, %%rsi\n"
        "mov %3, %%rax\n"
        "syscall\n"
        "test %%rax, %%rax\n"
        "jnz 1f\n"
        "mov %%r13, %%rdi\n"
        "call *%%r12\n"
        "mov $60, %%eax\n"
        "xor %%edi, %%edi\n"
        "syscall\n"
        "ud2\n"
        "1:\n"
        : "=a"(ret)
        : "r"(args), "r"((u64)sizeof(*args)), "i"(SYS_CLONE3), "r"(r12_fn), "r"(r13_arg)
        : "rcx", "r11", "rdi", "rsi", "memory");
    return ret;
}

static int case_proc_clone3_futex(void) {
    struct thread_state ts;
    ts.ready = 0;
    ts.child_tid = 0;
    ts.work_done = 0;

    /* Sanity-check FUTEX_WAIT mismatch returns -EAGAIN immediately. */
    long mis = sc6(SYS_FUTEX, (long)&ts.ready, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 99, 0, 0, 0);
    if (mis != -EAGAIN) return fail_val("expected -EAGAIN on futex mismatch", mis);

    struct kernel_clone_args args;
    memset(&args, 0, sizeof(args));
    args.flags = CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS
                 | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    args.child_tid = (u64)&ts.child_tid;
    args.stack = (u64)g_thread_stack;
    args.stack_size = sizeof(g_thread_stack);
    args.tls = (u64)g_thread_tls;

    long tid = raw_clone3_spawn(&args, thread_entry, &ts);
    if (tid <= 0) return fail_val("clone3 failed", tid);

    /* Wait until child marks ready=1 and wakes us via FUTEX_WAKE. */
    for (int spins = 0; spins < 1000 && __atomic_load_n(&ts.ready, __ATOMIC_ACQUIRE) == 0; spins++) {
        (void)sc6(SYS_FUTEX, (long)&ts.ready, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, 0, 0, 0);
    }
    if (ts.ready != 1 || ts.work_done != 0xDEADBEEFu) {
        return fail("clone3 thread did not run or futex wake failed");
    }

    /* CLONE_CHILD_SETTID must have written the child's nonzero TID (may already be
     * cleared to 0 if the child exited before we checked, so capture tid from clone3). */
    u32 settled_tid = __atomic_load_n(&ts.child_tid, __ATOMIC_ACQUIRE);
    if (settled_tid != 0 && settled_tid != (u32)tid) {
        return fail_val("CLONE_CHILD_SETTID wrote unexpected tid", (long)settled_tid);
    }

    /* Bounded wait for CLONE_CHILD_CLEARTID to clear child_tid to 0 on thread exit. */
    for (int spins = 0; spins < 1000 && __atomic_load_n(&ts.child_tid, __ATOMIC_ACQUIRE) != 0; spins++) {
        u32 cur = __atomic_load_n(&ts.child_tid, __ATOMIC_ACQUIRE);
        if (cur == 0) break;
        (void)sc6(SYS_FUTEX, (long)&ts.child_tid, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, cur, 0, 0, 0);
    }
    u32 final_tid = __atomic_load_n(&ts.child_tid, __ATOMIC_ACQUIRE);
    if (final_tid != 0) {
        return fail_val("CLONE_CHILD_CLEARTID did not clear child_tid", (long)final_tid);
    }
    return 0;
}

static int case_proc_execve_helper(void) {
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork before execve", pid);
    if (pid == 0) {
        const char *argv[] = { "/bin/echo_exit", "skyuos", NULL };
        const char *envp[] = { "LX30_ENV=ok", NULL };
        (void)sc3(SYS_EXECVE, (long)"/bin/echo_exit", (long)argv, (long)envp);
        sc1(SYS_EXIT_GROUP, 99);
        __builtin_unreachable();
    }

    int status = 0;
    long w = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (w != pid) return fail_val("wait4 execve child", w);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 73) {
        return fail_val("execve helper exit status", status);
    }
    return 0;
}

/* The longest argument that Linux takes, without the NUL at its end. */
#define LONGEST_ARG (128 * 1024 - 1L)

/* Runs a program with `size` bytes of arguments, whose text is `text`. The result is its exit status
 * or the error of `execve`. */
static long run_with_long_args(const char *text, long size) {
    const char *args[12] = { "/bin/echo_exit", "skyuos" };
    const char *env[] = { "LX30_ENV=ok", NULL, NULL };
    int count = 2;
    for (; size >= LONGEST_ARG; size -= LONGEST_ARG) args[count++] = text;
    if (size > 0) env[1] = text + LONGEST_ARG - size;
    long pid = sc0(SYS_FORK);
    if (pid < 0) return pid;
    if (pid == 0) {
        long r = sc3(SYS_EXECVE, (long)args[0], (long)args, (long)env);
        sc1(SYS_EXIT_GROUP, -r);
        __builtin_unreachable();
    }
    int status = -1;
    long w = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (w != pid) return w;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -status;
}

static int long_args_checks(char *text) {
    enum { MANY = 2048, OTHERS = 56, STEP = 28, MOST = 7 * LONGEST_ARG };
    const char *args[] = { "/bin/echo_exit", "skyuos", text, NULL };
    const char *env[] = { "LX30_ENV=ok", NULL };
    for (long i = 0; i <= LONGEST_ARG; i++) text[i] = 'x';
    long r = sc3(SYS_EXECVE, (long)args[0], (long)args, (long)env);
    if (r != -E2BIG) return fail_val("execve with a string of 128 KiB", r);

    /* 8 MiB in all, which is more than the memory of the kernel. */
    static const char *many[MANY];
    text[LONGEST_ARG] = '\0';
    for (int i = 0; i < MANY - 1; i++) many[i] = text + LONGEST_ARG - 4095;
    r = sc3(SYS_EXECVE, (long)args[0], (long)many, (long)env);
    if (r != -E2BIG) return fail_val("execve with 8 MiB", r);
    r = sc3(SYS_EXECVE, (long)args[0], (long)args, (long)many);
    if (r != -E2BIG) return fail_val("execve with an environment of 8 MiB", r);

    r = run_with_long_args(text, MOST);
    if (r != 73) return fail_val("execve with long arguments", r);

    /* More and more processes leave less memory. Get close to the largest size that fits. The kernel
     * must not run out of memory. */
    long pids[OTHERS];
    int rc = 0, others = 0;
    for (; others < OTHERS; others++) {
        long pid = sc0(SYS_FORK);
        if (pid < 0) {
            rc = fail_val("fork of a waiting process", pid);
            break;
        }
        while (pid == 0) sc0(SYS_PAUSE);
        pids[others] = pid;
        long fits = 0, too_big = MOST + 1;
        while (others % STEP == STEP - 1 && too_big - fits > 4096) {
            long size = (fits + too_big) / 2;
            r = run_with_long_args(text, size);
            if (r != 73 && r != ENOMEM) rc = fail_val("execve with many processes", r);
            if (r == 73) fits = size;
            else too_big = size;
        }
    }
    while (others > 0) {
        long pid = pids[--others];
        sc2(SYS_KILL, pid, SIGKILL);
        sc4(SYS_WAIT4, pid, 0, 0, 0);
    }
    return rc;
}

static int case_proc_execve_long_args(void) {
    const long size = LONGEST_ARG + 1;
    long text = sc6(SYS_MMAP, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (text < 0) return fail_val("mmap", text);
    int rc = long_args_checks((char *)text);
    long r = sc2(SYS_MUNMAP, text, size);
    if (rc == 0 && r != 0) return fail_val("munmap", r);
    return rc;
}

static long make_file(const char *path, const char *text, long mode) {
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_EXCL | O_WRONLY, mode);
    if (fd < 0) return fd;
    long len = (long)c_strlen(text);
    long r = sc3(SYS_WRITE, fd, (long)text, len);
    sc1(SYS_CLOSE, fd);
    return r == len ? 0 : r;
}

static int script_checks(void) {
    /* The first argument has to come from the script. */
    int status = run_echo("/ltp_script", "other");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 73) return fail_val("script", status);
    status = run_echo("/ltp_nested", "other");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 73) return fail_val("nested script", status);

    static const struct { const char *path; long want; } bad[] = {
        { "/ltp_loop", -ELOOP }, { "/ltp_lost", -ENOENT },
        { "/ltp_plain", -ENOEXEC }, { "/ltp_data", -EACCES },
    };
    const char *argv[] = { "x", NULL };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        long r = sc3(SYS_EXECVE, (long)bad[i].path, (long)argv, 0);
        if (r != bad[i].want) return fail_val(bad[i].path, r);
    }
    return 0;
}

static int case_proc_execve_script(void) {
    static const struct { const char *path, *text; long mode; } files[] = {
        { "/ltp_script", "#! /bin/echo_exit skyuos\nignored\n", 0755 },
        { "/ltp_nested", "#!/ltp_script", 0755 },
        { "/ltp_loop", "#!/ltp_loop\n", 0755 },
        { "/ltp_lost", "#!/bin/no_such_file\n", 0755 },
        { "/ltp_plain", "echo hello\n", 0755 },
        { "/ltp_data", "#!/bin/echo_exit skyuos\n", 0644 },
    };
    const size_t count = sizeof(files) / sizeof(files[0]);
    long r = 0;
    for (size_t i = 0; i < count && r == 0; i++) {
        r = make_file(files[i].path, files[i].text, files[i].mode);
    }
    int rc = r == 0 ? script_checks() : fail_val("make the scripts", r);
    for (size_t i = 0; i < count; i++) {
        long gone = sc3(SYS_UNLINKAT, AT_FDCWD, (long)files[i].path, 0);
        if (rc == 0 && gone != 0) return fail_val("unlink a script", gone);
    }
    return rc;
}

static int case_proc_fork_shared_offset(void) {
    const char *path = "/ltp_fork_offset.txt";
    static const char want[] = "ECHO_EXIT_OK\nECHO_EXIT_OK\nECHO_EXIT_OK\n";
    const long len = sizeof(want) - 1;
    char buf[64];
    int status, rc = -1;

    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) return fail_val("openat", fd);

    /* Like the shell loop `for i in 1 2 3; do /bin/echo_exit skyuos; done > file`. */
    for (int i = 0; i < 3; i++) {
        long pid = sc0(SYS_FORK);
        if (pid < 0) { fail_val("fork writer", pid); goto out; }
        if (pid == 0) {
            const char *argv[] = { "/bin/echo_exit", "skyuos", NULL };
            const char *envp[] = { "LX30_ENV=ok", NULL };
            if (sc2(SYS_DUP2, fd, 1) == 1) {
                (void)sc3(SYS_EXECVE, (long)"/bin/echo_exit", (long)argv, (long)envp);
            }
            sc1(SYS_EXIT_GROUP, 99);
            __builtin_unreachable();
        }
        status = 0;
        if (sc4(SYS_WAIT4, pid, (long)&status, 0, 0) != pid
            || !WIFEXITED(status) || WEXITSTATUS(status) != 73) {
            fail_val("writer exit status", status);
            goto out;
        }
    }
    memset(buf, 0, sizeof(buf));
    long pos = sc3(SYS_LSEEK, fd, 0, SEEK_CUR);
    if (pos != len) { fail_val("offset after writers", pos); goto out; }
    long n = sc4(SYS_PREAD64, fd, (long)buf, sizeof(buf), 0);
    if (n != len || c_memcmp(buf, want, (size_t)len) != 0) {
        fail_val("writers overwrote each other", n);
        goto out;
    }

    /* A child moves the offset by reading, sets a status flag and closes its copy. */
    if (sc3(SYS_LSEEK, fd, 0, SEEK_SET) != 0) { fail("lseek SEEK_SET"); goto out; }
    long pid = sc0(SYS_FORK);
    if (pid < 0) { fail_val("fork reader", pid); goto out; }
    if (pid == 0) {
        int ok = sc3(SYS_READ, fd, (long)buf, 5) == 5
            && sc3(SYS_FCNTL, fd, F_SETFL, O_APPEND) == 0
            && sc1(SYS_CLOSE, fd) == 0;
        sc1(SYS_EXIT_GROUP, ok ? 0 : 1);
        __builtin_unreachable();
    }
    status = 0;
    if (sc4(SYS_WAIT4, pid, (long)&status, 0, 0) != pid || status != 0) {
        fail_val("reader exit status", status);
        goto out;
    }
    pos = sc3(SYS_LSEEK, fd, 0, SEEK_CUR);
    if (pos != 5) { fail_val("offset after reader", pos); goto out; }
    long fl = sc3(SYS_FCNTL, fd, F_GETFL, 0);
    if (fl < 0 || (fl & O_APPEND) == 0) { fail_val("O_APPEND not shared", fl); goto out; }
    rc = 0;
out:
    sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    return rc;
}

static volatile int g_sigusr1_count = 0;
static volatile int g_sigusr2_count = 0;

extern void sig_restorer(void);
__asm__(
    ".text\n"
    ".globl sig_restorer\n"
    ".type sig_restorer, @function\n"
    "sig_restorer:\n"
    "  mov $15, %eax\n"
    "  syscall\n"
    "  ud2\n");

static void sig_handler(int sig, void *info, void *ucontext) {
    (void)info;
    (void)ucontext;
    if (sig == SIGUSR1) g_sigusr1_count++;
    if (sig == SIGUSR2) g_sigusr2_count++;
}

/* Waits until the pipe is closed on the other side, or until a signal ends the process. */
static void wait_for_eof(long read_fd) __attribute__((noreturn));
static void wait_for_eof(long read_fd) {
    char c;
    while (sc3(SYS_READ, read_fd, (long)&c, 1) > 0) { }
    sc1(SYS_EXIT_GROUP, 9);
    __builtin_unreachable();
}

/* Starts, stops, continues and ends jobs the way a shell with job control does. */
static int case_proc_job_control(void) {
    int hold[2];
    long r = sc1(SYS_PIPE, (long)hold);
    if (r != 0) return fail_val("pipe", r);

    long shell = sc0(SYS_FORK);
    if (shell < 0) return fail_val("fork shell", shell);
    if (shell > 0) {
        int status = 0;
        sc1(SYS_CLOSE, hold[0]);
        r = sc4(SYS_WAIT4, shell, (long)&status, 0, 0);
        sc1(SYS_CLOSE, hold[1]);
        if (r != shell || status != 0) return fail_val("shell step", WEXITSTATUS(status));
        return 0;
    }

#define SHELL_CHECK(step, cond) \
    do { if (!(cond)) { sc1(SYS_EXIT_GROUP, (step)); __builtin_unreachable(); } } while (0)

    long self = sc0(SYS_GETPID);
    SHELL_CHECK(1, sc0(SYS_SETSID) == self);
    SHELL_CHECK(2, sc2(SYS_SETPGID, 0, 0) == -EPERM);

    /* The first process ends at once, and the others still join its group. */
    long pids[3];
    for (int i = 0; i < 3; i++) {
        pids[i] = sc0(SYS_FORK);
        SHELL_CHECK(3, pids[i] >= 0);
        if (pids[i] == 0) {
            long group = i == 0 ? 0 : pids[0];
            sc1(SYS_CLOSE, hold[1]);
            if (sc2(SYS_SETPGID, 0, group) != 0) sc1(SYS_EXIT_GROUP, 8);
            if (i == 0) sc1(SYS_EXIT_GROUP, 0);
            wait_for_eof(hold[0]);
        }
        r = sc2(SYS_SETPGID, pids[i], pids[0]);
        SHELL_CHECK(4, r == 0);
        SHELL_CHECK(5, sc1(SYS_GETPGID, pids[i]) == pids[0]);
    }
    int status = 0;
    SHELL_CHECK(6, sc4(SYS_WAIT4, -pids[0], (long)&status, 0, 0) == pids[0] && status == 0);
    SHELL_CHECK(7, sc4(SYS_WAIT4, 0, (long)&status, WNOHANG, 0) == -ECHILD);

    /* Ctrl-Z and `fg`. The shell hears once from each process, if it asks. */
    const int changes[2][3] = {
        { SIGTSTP, WUNTRACED, SIGTSTP << 8 | 0x7f },
        { SIGCONT, WCONTINUED, 0xffff },
    };
    for (int i = 0; i < 2; i++) {
        SHELL_CHECK(12, sc2(SYS_KILL, -pids[0], changes[i][0]) == 0);
        long first = 0;
        for (int j = 0; j < 2; j++) {
            r = sc4(SYS_WAIT4, -pids[0], (long)&status, changes[i][1], 0);
            SHELL_CHECK(13, (r == pids[1] || r == pids[2]) && r != first);
            SHELL_CHECK(14, status == changes[i][2]);
            first = r;
        }
        int options = WNOHANG | WUNTRACED | WCONTINUED;
        SHELL_CHECK(15, sc4(SYS_WAIT4, -pids[0], (long)&status, options, 0) == 0);
    }

    /* A shell that exits with a stopped job. `SIGHUP` ends the job, which closes the pipe. */
    int alive[2];
    SHELL_CHECK(16, sc1(SYS_PIPE, (long)alive) == 0);
    long inner = sc0(SYS_FORK);
    if (inner == 0) {
        long job = sc0(SYS_FORK);
        if (job == 0) wait_for_eof(hold[0]);
        sc2(SYS_SETPGID, job, job);
        sc2(SYS_KILL, job, SIGSTOP);
        r = sc4(SYS_WAIT4, job, (long)&status, WUNTRACED, 0);
        sc1(SYS_EXIT_GROUP, r == job && status == (SIGSTOP << 8 | 0x7f) ? 0 : 1);
    }
    sc1(SYS_CLOSE, alive[1]);
    SHELL_CHECK(17, sc4(SYS_WAIT4, inner, (long)&status, 0, 0) == inner && status == 0);
    char c;
    SHELL_CHECK(18, sc3(SYS_READ, alive[0], (long)&c, 1) == 0);
    sc1(SYS_CLOSE, alive[0]);

    SHELL_CHECK(8, sc2(SYS_KILL, -pids[0], SIGTERM) == 0);
    for (int i = 0; i < 2; i++) {
        r = sc4(SYS_WAIT4, -pids[0], (long)&status, 0, 0);
        SHELL_CHECK(9, r == pids[1] || r == pids[2]);
        SHELL_CHECK(10, WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    }
    SHELL_CHECK(11, sc2(SYS_KILL, -pids[0], 0) == -ESRCH);
#undef SHELL_CHECK
    sc1(SYS_EXIT_GROUP, 0);
    __builtin_unreachable();
}

/* Gives up root in a child, which must not change the parent. */
static int case_proc_ids_and_umask(void) {
    const char *path = "/ltp_own";
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork", pid);
    if (pid == 0) {
        u32 ids[3] = { 9, 9, 9 };
        long r = sc1(SYS_UMASK, 0077);
        if (r < 0) sc1(SYS_EXIT_GROUP, 1);
        if (sc2(SYS_SETGROUPS, 0, 0) != 0) sc1(SYS_EXIT_GROUP, 2);
        if (sc3(SYS_SETRESGID, 100, 100, 100) != 0) sc1(SYS_EXIT_GROUP, 3);
        if (sc3(SYS_SETRESUID, 1000, 1001, 1000) != 0) sc1(SYS_EXIT_GROUP, 4);
        if (sc3(SYS_SETRESUID, 0, 0, 0) != -EPERM) sc1(SYS_EXIT_GROUP, 5);
        r = sc3(SYS_GETRESUID, (long)&ids[0], (long)&ids[1], (long)&ids[2]);
        if (r != 0 || ids[0] != 1000 || ids[1] != 1001 || ids[2] != 1000) sc1(SYS_EXIT_GROUP, 6);
        if (sc2(SYS_CREAT, (long)path, 0666) < 0) sc1(SYS_EXIT_GROUP, 7);
        sc1(SYS_EXIT_GROUP, 0);
        __builtin_unreachable();
    }
    int status = 0;
    long r = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (r != pid || status != 0) return fail_val("child step", WEXITSTATUS(status));
    if (sc0(SYS_GETEUID) != 0) return fail("parent lost root");
    long mask = sc1(SYS_UMASK, 0022);
    if (mask != 0022) return fail_val("umask of the parent", mask);

    struct linux_stat st;
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return fail_val("open", fd);
    r = sc2(SYS_FSTAT, fd, (long)&st);
    sc1(SYS_CLOSE, fd);
    (void)sc3(SYS_UNLINKAT, AT_FDCWD, (long)path, 0);
    if (r != 0) return fail_val("fstat", r);
    if ((st.st_mode & 07777) != 0600) return fail_val("mode", st.st_mode);
    if (st.st_uid != 1001 || st.st_gid != 100) return fail_val("owner", st.st_uid);
    return 0;
}

static int case_proc_signals(void) {
    g_sigusr1_count = 0;
    g_sigusr2_count = 0;

    struct kernel_sigaction act, old;
    memset(&act, 0, sizeof(act));
    memset(&old, 0, sizeof(old));
    act.sa_handler = (u64)sig_handler;
    act.sa_flags = SA_RESTORER | SA_SIGINFO;
    act.sa_restorer = (u64)sig_restorer;

    long r = sc4(SYS_RT_SIGACTION, SIGUSR1, (long)&act, (long)&old, 8);
    if (r != 0) return fail_val("rt_sigaction SIGUSR1", r);
    r = sc4(SYS_RT_SIGACTION, SIGUSR2, (long)&act, 0, 8);
    if (r != 0) return fail_val("rt_sigaction SIGUSR2", r);

    u64 mask = 1ULL << (SIGUSR1 - 1);
    u64 oldmask = 0;
    if (sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, (long)&mask, (long)&oldmask, 8) != 0) {
        return fail("rt_sigprocmask SIG_BLOCK");
    }

    long pid = sc0(SYS_GETPID);
    long tid = sc0(SYS_GETTID);
    if (sc2(SYS_KILL, pid, SIGUSR1) != 0) return fail("kill SIGUSR1");
    if (g_sigusr1_count != 0) return fail("SIGUSR1 delivered while blocked");

    if (sc4(SYS_RT_SIGPROCMASK, SIG_UNBLOCK, (long)&mask, 0, 8) != 0) {
        return fail("rt_sigprocmask SIG_UNBLOCK");
    }
    if (g_sigusr1_count != 1) return fail_val("SIGUSR1 handler count after unblock", g_sigusr1_count);

    if (sc3(SYS_TGKILL, pid, tid, SIGUSR2) != 0) return fail("tgkill SIGUSR2");
    if (g_sigusr2_count != 1) return fail_val("SIGUSR2 handler count after tgkill", g_sigusr2_count);
    return 0;
}

static volatile int g_alarm_count = 0;
static volatile int g_child_count = 0;

static void timer_handler(int sig, void *info, void *ucontext) {
    (void)info;
    (void)ucontext;
    if (sig == SIGALRM) g_alarm_count++;
    if (sig == SIGCHLD) g_child_count++;
}

/* Runs a child for at most `ms`, the way `timeout` of coreutils does. SIGALRM and SIGCHLD are
 * blocked except in `rt_sigsuspend`. A child that takes too long gets SIGTERM. */
static long run_with_limit(int child_ends, long ms, int *status) {
    const u64 none = 0;
    struct itimerspec limit = { { 0, 0 }, { ms / 1000, ms % 1000 * 1000000 } };
    i32 timer = -1;
    g_alarm_count = 0;
    g_child_count = 0;
    long r = sc3(SYS_TIMER_CREATE, CLOCK_REALTIME, 0, (long)&timer);
    if (r != 0) return r;
    long pid = sc0(SYS_FORK);
    if (pid < 0) return pid;
    if (pid == 0) {
        if (child_ends) sc1(SYS_EXIT_GROUP, 3);
        for (;;) sc2(SYS_RT_SIGSUSPEND, (long)&none, 8);
    }
    r = sc4(SYS_TIMER_SETTIME, timer, 0, (long)&limit, 0);
    if (r != 0) return r;
    while (g_child_count == 0) {
        r = sc2(SYS_RT_SIGSUSPEND, (long)&none, 8);
        if (r != -EINTR) return r;
        if (g_alarm_count == 1 && g_child_count == 0) {
            r = sc2(SYS_KILL, pid, SIGTERM);
            if (r != 0) return r;
        }
    }
    r = sc4(SYS_WAIT4, pid, (long)status, 0, 0);
    if (r != pid) return r;
    return sc1(SYS_TIMER_DELETE, timer);
}

static int case_proc_timers(void) {
    struct kernel_sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = (u64)timer_handler;
    act.sa_flags = SA_RESTORER | SA_SIGINFO;
    act.sa_restorer = (u64)sig_restorer;
    long r = sc4(SYS_RT_SIGACTION, SIGALRM, (long)&act, 0, 8);
    if (r != 0) return fail_val("rt_sigaction SIGALRM", r);
    r = sc4(SYS_RT_SIGACTION, SIGCHLD, (long)&act, 0, 8);
    if (r != 0) return fail_val("rt_sigaction SIGCHLD", r);

    /* The timer interrupts a program between two system calls. The hypervisor of this test has no
     * timer interrupt, so a loop without calls would go on forever. */
    struct itimerval every = { { 0, 5000 }, { 0, 20000 } }, off, left;
    memset(&off, 0, sizeof(off));
    memset(&left, 0, sizeof(left));
    g_alarm_count = 0;
    r = sc3(SYS_SETITIMER, ITIMER_REAL, (long)&every, 0);
    if (r != 0) return fail_val("setitimer", r);
    for (int i = 0; g_alarm_count < 2 && i < 10000000; i++) sc0(SYS_GETPID);
    if (g_alarm_count < 2) return fail_val("SIGALRM in a loop", g_alarm_count);
    r = sc0(SYS_PAUSE);
    if (r != -EINTR) return fail_val("pause", r);
    r = sc2(SYS_GETITIMER, ITIMER_REAL, (long)&left);
    if (r != 0 || left.it_interval.tv_usec != 5000) return fail_val("getitimer", r);
    r = sc3(SYS_SETITIMER, ITIMER_REAL, (long)&off, 0);
    if (r != 0) return fail_val("setitimer to 0", r);
    r = sc1(SYS_ALARM, 100);
    if (r != 0) return fail_val("alarm", r);
    r = sc1(SYS_ALARM, 0);
    if (r != 100) return fail_val("alarm seconds left", r);

    /* A libc timer with SIGEV_THREAD sends a signal that a helper thread waits for. */
    const int sig = 34;
    u64 blocked = (1ULL << (sig - 1)) | (1ULL << (SIGALRM - 1)) | (1ULL << (SIGCHLD - 1));
    u64 old_mask = 0, set = 1ULL << (sig - 1), pending = 0;
    r = sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, (long)&blocked, (long)&old_mask, 8);
    if (r != 0) return fail_val("rt_sigprocmask", r);
    struct sigevent event;
    memset(&event, 0, sizeof(event));
    event.sigev_value = 0x1122334455667788UL;
    event.sigev_signo = sig;
    event.sigev_notify = SIGEV_THREAD_ID;
    event.sigev_notify_thread_id = (i32)sc0(SYS_GETTID);
    i32 timer = -1;
    r = sc3(SYS_TIMER_CREATE, CLOCK_MONOTONIC, (long)&event, (long)&timer);
    if (r != 0) return fail_val("timer_create", r);
    struct itimerspec tick = { { 0, 10000000 }, { 0, 10000000 } }, rest;
    r = sc4(SYS_TIMER_SETTIME, timer, 0, (long)&tick, 0);
    if (r != 0) return fail_val("timer_settime", r);
    r = sc2(SYS_TIMER_GETTIME, timer, (long)&rest);
    if (r != 0 || rest.it_value.tv_nsec <= 0 || rest.it_value.tv_nsec > 10000000)
        return fail_val("timer_gettime", r);
    for (int i = 0; i < 2; i++) {
        i32 info[32];
        memset(info, 0, sizeof(info));
        r = sc4(SYS_RT_SIGTIMEDWAIT, (long)&set, (long)info, 0, 8);
        if (r != sig) return fail_val("rt_sigtimedwait", r);
        if (info[0] != sig || info[2] != SI_TIMER || info[4] != timer)
            return fail_val("siginfo code", info[2]);
        if (c_memcmp(&info[6], &event.sigev_value, 8) != 0) return fail("siginfo value");
        r = sc1(SYS_TIMER_GETOVERRUN, timer);
        if (r != info[5]) return fail_val("timer_getoverrun", r);
    }
    /* Signals that nobody takes are pending once, and count the expirations that they missed. */
    struct timespec nap = { 0, 45000000 }, no_time = { 0, 0 };
    r = sc4(SYS_RT_SIGTIMEDWAIT, (long)&(u64){ 1UL << (SIGALRM - 1) }, 0, (long)&nap, 8);
    if (r != -EAGAIN) return fail_val("rt_sigtimedwait timeout", r);
    r = sc2(SYS_RT_SIGPENDING, (long)&pending, 8);
    if (r != 0 || pending != set) return fail_val("rt_sigpending", (long)pending);
    r = sc4(SYS_RT_SIGTIMEDWAIT, (long)&set, 0, (long)&no_time, 8);
    if (r != sig) return fail_val("rt_sigtimedwait of a pending signal", r);
    r = sc1(SYS_TIMER_GETOVERRUN, timer);
    if (r < 2) return fail_val("overruns", r);
    r = sc1(SYS_TIMER_DELETE, timer);
    if (r != 0) return fail_val("timer_delete", r);
    (void)sc4(SYS_RT_SIGTIMEDWAIT, (long)&set, 0, (long)&no_time, 8);
    r = sc1(SYS_TIMER_DELETE, timer);
    if (r != -EINVAL) return fail_val("timer_delete twice", r);

    /* `timeout` lets a quick child end by itself, and stops a slow one. */
    int status = 0;
    r = run_with_limit(1, 60000, &status);
    if (r != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 3 || g_alarm_count != 0)
        return fail_val("quick child", r);
    r = run_with_limit(0, 30, &status);
    if (r != 0 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM || g_alarm_count != 1)
        return fail_val("slow child", r);

    act.sa_handler = 0;
    sc4(SYS_RT_SIGACTION, SIGALRM, (long)&act, 0, 8);
    sc4(SYS_RT_SIGACTION, SIGCHLD, (long)&act, 0, 8);
    r = sc4(SYS_RT_SIGPROCMASK, SIG_SETMASK, (long)&old_mask, 0, 8);
    if (r != 0) return fail_val("rt_sigprocmask SIG_SETMASK", r);
    return 0;
}

static void sleep_ms(long ms) {
    struct timespec nap = { ms / 1000, ms % 1000 * 1000000 };
    (void)sc2(SYS_NANOSLEEP, (long)&nap, 0);
}

/* A child that is stopped and continued in each of these waits, and must not notice. */
static int wait_while_stopped(const i32 *pfd) {
    struct timespec nap = { 0, 40000000 }, rest = { 7, 7 };
    if (sc2(SYS_NANOSLEEP, (long)&nap, (long)&rest) != 0) return 11;
    char c = 0;
    if (sc3(SYS_READ, pfd[0], (long)&c, 1) != 1 || c != 'a') return 12;
    int word = 0;
    nap.tv_nsec = 40000000;
    struct timespec now;
    if (sc2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (long)&now) != 0) return 13;
    now.tv_nsec += nap.tv_nsec;
    if (now.tv_nsec >= 1000000000) {
        now.tv_nsec -= 1000000000;
        now.tv_sec++;
    }
    const int op = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG;
    if (sc6(SYS_FUTEX, (long)&word, op, 0, (long)&now, 0, -1) != -ETIMEDOUT) return 14;
    /* SIGALRM is blocked except here. */
    const u64 none = 0;
    if (sc2(SYS_RT_SIGSUSPEND, (long)&none, 8) != -EINTR) return 15;
    return g_alarm_count == 1 ? 0 : 16;
}

/* Signals that end no wait, or that end it only until the handler has run. */
static int case_proc_restart(void) {
    struct kernel_sigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = (u64)timer_handler;
    act.sa_flags = SA_RESTORER | SA_SIGINFO | SA_RESTART;
    act.sa_restorer = (u64)sig_restorer;
    long r = sc4(SYS_RT_SIGACTION, SIGALRM, (long)&act, 0, 8);
    if (r != 0) return fail_val("rt_sigaction", r);
    i32 pfd[2];
    r = sc2(SYS_PIPE2, (long)pfd, 0);
    if (r != 0) return fail_val("pipe2", r);

    /* With SA_RESTART, `read` and `wait4` go on after the handler. */
    struct itimerval soon = { { 0, 0 }, { 0, 5000 } };
    int status = 0;
    char c = 0;
    for (int i = 0; i < 2; i++) {
        long pid = sc0(SYS_FORK);
        if (pid < 0) return fail_val("fork", pid);
        if (pid == 0) {
            sleep_ms(40);
            if (i == 0) sc3(SYS_WRITE, pfd[1], (long)"x", 1);
            sc1(SYS_EXIT_GROUP, 5);
        }
        g_alarm_count = 0;
        r = sc3(SYS_SETITIMER, ITIMER_REAL, (long)&soon, 0);
        if (r != 0) return fail_val("setitimer", r);
        if (i == 0) {
            r = sc3(SYS_READ, pfd[0], (long)&c, 1);
            if (r != 1 || c != 'x' || g_alarm_count != 1) return fail_val("restarted read", r);
        }
        r = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
        if (r != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 5 || g_alarm_count != 1)
            return fail_val("restarted wait4", r);
    }
    /* Without it, and in calls with a timeout, they fail. On a slow machine, the timer can run
     * out before the call, so it repeats. */
    const struct itimerval off = { { 0, 0 }, { 0, 0 } };
    soon.it_interval = soon.it_value;
    r = sc3(SYS_SETITIMER, ITIMER_REAL, (long)&soon, 0);
    if (r != 0) return fail_val("repeated setitimer", r);
    struct timespec nap = { 60, 0 };
    r = sc2(SYS_NANOSLEEP, (long)&nap, (long)&nap);
    if (r != -EINTR || nap.tv_sec != 59) return fail_val("nanosleep", r);
    act.sa_flags &= ~SA_RESTART;
    r = sc4(SYS_RT_SIGACTION, SIGALRM, (long)&act, 0, 8);
    if (r != 0) return fail_val("rt_sigaction without SA_RESTART", r);
    r = sc3(SYS_READ, pfd[0], (long)&c, 1);
    if (r != -EINTR) return fail_val("interrupted read", r);
    r = sc3(SYS_SETITIMER, ITIMER_REAL, (long)&off, 0);
    if (r != 0) return fail_val("setitimer off", r);

    /* A stopped process goes on with its wait. */
    const u64 set = 1UL << (SIGALRM - 1);
    r = sc4(SYS_RT_SIGPROCMASK, SIG_BLOCK, (long)&set, 0, 8);
    if (r != 0) return fail_val("rt_sigprocmask", r);
    g_alarm_count = 0;
    long pid = sc0(SYS_FORK);
    if (pid < 0) return fail_val("fork", pid);
    if (pid == 0) sc1(SYS_EXIT_GROUP, wait_while_stopped(pfd));
    for (int i = 0; i < 4; i++) {
        sleep_ms(15);
        r = sc2(SYS_KILL, pid, SIGSTOP);
        if (r != 0) return fail_val("kill SIGSTOP", r);
        sleep_ms(5);
        r = sc2(SYS_KILL, pid, SIGCONT);
        if (r != 0) return fail_val("kill SIGCONT", r);
        sleep_ms(50);
        if (i == 1) sc3(SYS_WRITE, pfd[1], (long)"a", 1);
        if (i == 3) sc2(SYS_KILL, pid, SIGALRM);
    }
    r = sc4(SYS_WAIT4, pid, (long)&status, 0, 0);
    if (r != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return fail_val("stopped child", status);

    r = sc4(SYS_RT_SIGPROCMASK, SIG_UNBLOCK, (long)&set, 0, 8);
    act.sa_handler = 0;
    sc4(SYS_RT_SIGACTION, SIGALRM, (long)&act, 0, 8);
    sc1(SYS_CLOSE, pfd[0]);
    sc1(SYS_CLOSE, pfd[1]);
    return r;
}

/* ============================================================================
 * 5. Misc & pseudo-fs tests
 * ============================================================================ */

static int case_misc_ids_session_umask(void) {
    long pid = sc0(SYS_GETPID);
    long ppid = sc0(SYS_GETPPID);
    long tid = sc0(SYS_GETTID);
    /* SkyuOS LX16 uses NonZeroU32 TaskId so PID 1 records ppid == 1 (see misc_syscalls.rs). */
    if (pid != 1 || ppid != 1 || tid != 1) return fail_val("pid/ppid/tid unexpected", ppid);

    if (sc0(SYS_GETUID) != 0 || sc0(SYS_GETEUID) != 0
        || sc0(SYS_GETGID) != 0 || sc0(SYS_GETEGID) != 0) {
        return fail("uid/gid unexpected");
    }

    long prev = sc1(SYS_UMASK, 0077);
    long cur = sc1(SYS_UMASK, prev);
    if (cur != 0077) return fail_val("umask roundtrip", cur);

    /* Forked child observes getppid() == 1 and can call setsid() cleanly. */
    long cpid = sc0(SYS_FORK);
    if (cpid < 0) return fail_val("fork for setsid", cpid);
    if (cpid == 0) {
        long cppid = sc0(SYS_GETPPID);
        long sid = sc0(SYS_SETSID);
        sc1(SYS_EXIT_GROUP, (cppid == 1 && sid > 0) ? 0 : 1);
        __builtin_unreachable();
    }
    int status = 0;
    if (sc4(SYS_WAIT4, cpid, (long)&status, 0, 0) != cpid
        || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return fail_val("child setsid failed", status);
    }
    return 0;
}

static int case_misc_uname_prlimit_sysinfo(void) {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (sc1(SYS_UNAME, (long)&uts) != 0) return fail("uname failed");
    if (uts.sysname[0] == '\0' || uts.machine[0] == '\0') return fail("uname empty fields");

    struct rlimit64 rl;
    memset(&rl, 0, sizeof(rl));
    if (sc4(SYS_PRLIMIT64, 0, RLIMIT_NOFILE, 0, (long)&rl) != 0) return fail("prlimit64 failed");
    if (rl.rlim_cur == 0 || rl.rlim_cur > rl.rlim_max) return fail("prlimit64 invalid bounds");

    struct linux_sysinfo si;
    memset(&si, 0, sizeof(si));
    if (sc1(SYS_SYSINFO, (long)&si) != 0) return fail("sysinfo failed");
    if (si.totalram == 0 || si.freeram > si.totalram || si.procs < 1) {
        return fail("sysinfo invalid values");
    }
    return 0;
}

static int case_misc_clock_getrandom(void) {
    struct timespec m1, m2, rt;
    memset(&m1, 0, sizeof(m1));
    memset(&m2, 0, sizeof(m2));
    memset(&rt, 0, sizeof(rt));
    if (sc2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (long)&m1) != 0) return fail("CLOCK_MONOTONIC 1");
    if (m1.tv_nsec < 0 || m1.tv_nsec >= 1000000000L) return fail_val("CLOCK_MONOTONIC 1 tv_nsec", m1.tv_nsec);
    if (sc2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (long)&m2) != 0) return fail("CLOCK_MONOTONIC 2");
    if (m2.tv_nsec < 0 || m2.tv_nsec >= 1000000000L) return fail_val("CLOCK_MONOTONIC 2 tv_nsec", m2.tv_nsec);
    if (m2.tv_sec < m1.tv_sec || (m2.tv_sec == m1.tv_sec && m2.tv_nsec < m1.tv_nsec)) {
        return fail("CLOCK_MONOTONIC went backwards");
    }
    if (sc2(SYS_CLOCK_GETTIME, CLOCK_REALTIME, (long)&rt) != 0) return fail("CLOCK_REALTIME");
    if (rt.tv_nsec < 0 || rt.tv_nsec >= 1000000000L) return fail_val("CLOCK_REALTIME tv_nsec", rt.tv_nsec);

    /* Python's asyncio asks for the resolution before it does anything else. */
    struct timespec res = {-1, -1}, c1, c2;
    long r = sc2(SYS_CLOCK_GETRES, CLOCK_MONOTONIC, (long)&res);
    if (r != 0 || res.tv_sec != 0 || res.tv_nsec <= 0) return fail_val("clock_getres", r);
    r = sc2(SYS_CLOCK_GETRES, 99, (long)&res);
    if (r != -EINVAL) return fail_val("clock_getres of no clock", r);
    /* The C library calls this for time() if there is no vDSO. */
    long now = 0;
    r = sc1(SYS_TIME, (long)&now);
    if (r < 0 || r != now) return fail_val("time", r);
    r = sc2(SYS_CLOCK_GETTIME, CLOCK_PROCESS_CPUTIME_ID, (long)&c1);
    if (r != 0) return fail_val("CLOCK_PROCESS_CPUTIME_ID", r);
    for (volatile int i = 0; i < 1000000; i++) {}
    r = sc2(SYS_CLOCK_GETTIME, CLOCK_PROCESS_CPUTIME_ID, (long)&c2);
    if (r != 0 || (c2.tv_sec == c1.tv_sec && c2.tv_nsec <= c1.tv_nsec)) return fail("no CPU time for a loop");

    u8 rbuf[32];
    memset(rbuf, 0, sizeof(rbuf));
    long gr = sc3(SYS_GETRANDOM, (long)rbuf, sizeof(rbuf), 0);
    if (gr != (long)sizeof(rbuf)) return fail_val("getrandom", gr);
    int nonzero = 0;
    for (size_t i = 0; i < sizeof(rbuf); i++) {
        if (rbuf[i] != 0) nonzero = 1;
    }
    if (!nonzero) return fail("getrandom returned all zeros");
    return 0;
}

static int case_misc_pseudofs(void) {
    long nfd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/null", O_RDWR, 0);
    if (nfd < 0) return fail_val("open /dev/null", nfd);
    char b[16];
    long nw = sc3(SYS_WRITE, nfd, (long)"discard", 7);
    long nr = sc3(SYS_READ, nfd, (long)b, sizeof(b));
    sc1(SYS_CLOSE, nfd);
    if (nw != 7) return fail("/dev/null write");
    if (nr != 0) return fail("/dev/null read not EOF");

    long zfd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/zero", O_RDONLY, 0);
    if (zfd < 0) return fail_val("open /dev/zero", zfd);
    memset(b, 0xAA, sizeof(b));
    long zr = sc3(SYS_READ, zfd, (long)b, sizeof(b));
    sc1(SYS_CLOSE, zfd);
    if (zr != (long)sizeof(b)) return fail("/dev/zero read");
    for (size_t i = 0; i < sizeof(b); i++) {
        if (b[i] != 0) return fail("/dev/zero nonzero byte");
    }

    long ufd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/dev/urandom", O_RDONLY, 0);
    if (ufd < 0) return fail_val("open /dev/urandom", ufd);
    memset(b, 0, sizeof(b));
    long ur = sc3(SYS_READ, ufd, (long)b, sizeof(b));
    sc1(SYS_CLOSE, ufd);
    if (ur != (long)sizeof(b)) return fail("/dev/urandom read");
    int nonzero = 0;
    for (size_t i = 0; i < sizeof(b); i++) {
        if (b[i] != 0) nonzero = 1;
    }
    if (!nonzero) return fail("/dev/urandom all zeros");

    long sfd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/proc/self/stat", O_RDONLY, 0);
    if (sfd < 0) return fail_val("open /proc/self/stat", sfd);
    char sbuf[128];
    memset(sbuf, 0, sizeof(sbuf));
    long sn = sc3(SYS_READ, sfd, (long)sbuf, sizeof(sbuf) - 1);
    sc1(SYS_CLOSE, sfd);
    if (sn < 4 || sbuf[0] != '1' || sbuf[1] != ' ' || sbuf[2] != '(') {
        return fail("/proc/self/stat format unexpected");
    }

    long pfd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/proc/self/fd", O_RDONLY | O_DIRECTORY, 0);
    if (pfd < 0) return fail_val("open /proc/self/fd", pfd);
    u8 dbuf[512];
    long dn = sc3(SYS_GETDENTS64, pfd, (long)dbuf, (long)sizeof(dbuf));
    sc1(SYS_CLOSE, pfd);
    if (dn <= 0) return fail_val("/proc/self/fd getdents64", dn);
    int saw0 = 0, saw1 = 0, saw2 = 0;
    long off = 0;
    while (off < dn) {
        if (dn - off < (long)DIRENT64_NAME_OFF) return fail("/proc/self/fd truncated header");
        struct linux_dirent64_hdr hdr;
        memcpy(&hdr, dbuf + off, sizeof(hdr));
        if (hdr.d_reclen < DIRENT64_NAME_OFF + 1 || hdr.d_reclen > (u16)(dn - off)) {
            return fail_val("/proc/self/fd bad reclen", hdr.d_reclen);
        }
        const char *name = (const char *)(dbuf + off + DIRENT64_NAME_OFF);
        if (c_streq(name, "0")) saw0 = 1;
        if (c_streq(name, "1")) saw1 = 1;
        if (c_streq(name, "2")) saw2 = 1;
        off += hdr.d_reclen;
    }
    if (!saw0 || !saw1 || !saw2) return fail("/proc/self/fd missing stdio fds");
    return 0;
}

#define PR_SET_NAME 15

/* Reads the small file `name` in the directory of the process `pid`, or follows it if it is a
 * link. Returns the length. */
static long read_proc(long pid, const char *name, int is_link, char *buf, size_t size) {
    char path[64] = "/proc/";
    char digits[24];
    size_t len = c_strlen(path), count = 0;
    for (long left = pid; left > 0; left /= 10) digits[count++] = (char)('0' + left % 10);
    while (count > 0) path[len++] = digits[--count];
    path[len++] = '/';
    memcpy(path + len, name, c_strlen(name) + 1);

    memset(buf, 0, size);
    if (is_link) return sc4(SYS_READLINKAT, AT_FDCWD, (long)path, (long)buf, (long)size - 1);
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return fd;
    long r = sc3(SYS_READ, fd, (long)buf, (long)size - 1);
    sc1(SYS_CLOSE, fd);
    return r;
}

/* Returns 1 if `text` has `part` in it. */
static int has_text(const char *text, const char *part) {
    size_t len = c_strlen(part);
    for (; *text; text++) {
        size_t i = 0;
        while (i < len && text[i] == part[i]) i++;
        if (i == len) return 1;
    }
    return 0;
}

/* Returns the state of a process in `stat`, behind its name in parentheses, or an error. */
static long state_of(long pid, char *buf, size_t size) {
    long r = read_proc(pid, "stat", 0, buf, size);
    if (r < 0) return r;
    long state = 0;
    for (long i = 0; i + 2 < r; i++) {
        if (buf[i] == ')') state = buf[i + 2];
    }
    return state;
}

/* Returns 1 if `/proc` lists the process `pid`. */
static long is_listed(long pid) {
    u8 buf[512];
    long fd = sc4(SYS_OPENAT, AT_FDCWD, (long)"/proc", O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0) return fd;
    long found = 0, len;
    while ((len = sc3(SYS_GETDENTS64, fd, (long)buf, sizeof(buf))) > 0) {
        for (long off = 0; off < len;) {
            struct linux_dirent64_hdr hdr;
            memcpy(&hdr, buf + off, sizeof(hdr));
            const char *name = (const char *)(buf + off + DIRENT64_NAME_OFF);
            long number = 0;
            while (*name >= '0' && *name <= '9') number = number * 10 + (*name++ - '0');
            if (*name == 0 && number == pid) found = 1;
            off += hdr.d_reclen;
        }
    }
    sc1(SYS_CLOSE, fd);
    return len < 0 ? len : found;
}

static int proc_process_checks(long pid) {
    static char buf[2048], own[256];
    /* The child sleeps in `read` before long. */
    struct timespec soon = { 0, 1000000 };
    long state = 0;
    for (int i = 0; i < 1000 && state != 'S'; i++) {
        sc2(SYS_NANOSLEEP, (long)&soon, 0);
        state = state_of(pid, buf, sizeof(buf));
    }
    if (state != 'S') return fail_val("state of the child", state);
    if (!has_text(buf, " (sky) worker) S ")) return fail("stat does not show the new name");
    if (is_listed(pid) != 1) return fail("/proc does not list the child");

    long r = read_proc(pid, "comm", 0, buf, sizeof(buf));
    if (r < 0 || !c_streq(buf, "sky) worker\n")) return fail_val("comm", r);
    r = read_proc(pid, "status", 0, buf, sizeof(buf));
    if (r < 0 || !has_text(buf, "Name:\tsky) worker\n") || !has_text(buf, "\nThreads:\t1\n")) {
        return fail_val("status", r);
    }
    r = read_proc(pid, "cwd", 1, buf, sizeof(buf));
    if (r != 4 || !c_streq(buf, "/bin")) return fail_val("cwd", r);

    /* The child is a copy of this process, with the same program and arguments. */
    static const struct { const char *name; int is_link; } same[] = {
        { "cmdline", 0 }, { "environ", 0 }, { "exe", 1 }, { "root", 1 },
    };
    long self = sc0(SYS_GETPID);
    for (size_t i = 0; i < sizeof(same) / sizeof(same[0]); i++) {
        long want = read_proc(self, same[i].name, same[i].is_link, own, sizeof(own));
        r = read_proc(pid, same[i].name, same[i].is_link, buf, sizeof(own));
        if (want < 0 || r != want || c_memcmp(buf, own, sizeof(own)) != 0) {
            return fail_val(same[i].name, r);
        }
    }

    /* It stays in `/proc` after its end, until `wait4` reports it. */
    if (sc2(SYS_KILL, pid, SIGTERM) != 0) return fail("kill the child");
    for (int i = 0; i < 1000 && state != 'Z'; i++) {
        sc2(SYS_NANOSLEEP, (long)&soon, 0);
        state = state_of(pid, buf, sizeof(buf));
    }
    if (state != 'Z') return fail_val("state of the ended child", state);
    r = read_proc(pid, "cmdline", 0, buf, sizeof(buf));
    if (r != 0) return fail_val("cmdline of the ended child", r);
    r = read_proc(pid, "exe", 1, buf, sizeof(buf));
    if (r != -ENOENT) return fail_val("exe of the ended child", r);
    int status = 0;
    if (sc4(SYS_WAIT4, pid, (long)&status, 0, 0) != pid || status != SIGTERM) {
        return fail_val("wait4", status);
    }
    r = read_proc(pid, "stat", 0, buf, sizeof(buf));
    if (r != -ENOENT) return fail_val("stat after wait4", r);
    if (is_listed(pid) != 0) return fail("/proc still lists the child");
    return 0;
}

static int case_misc_proc_processes(void) {
    int fds[2];
    long r = sc2(SYS_PIPE2, (long)fds, 0);
    if (r != 0) return fail_val("pipe2", r);
    long pid = sc0(SYS_FORK);
    if (pid == 0) {
        char byte;
        if (sc5(SYS_PRCTL, PR_SET_NAME, (long)"sky) worker", 0, 0, 0) == 0
            && sc1(SYS_CHDIR, (long)"/bin") == 0) {
            (void)sc3(SYS_READ, fds[0], (long)&byte, 1);
        }
        sc1(SYS_EXIT_GROUP, 99);
        __builtin_unreachable();
    }
    int rc = pid > 0 ? proc_process_checks(pid) : fail_val("fork", pid);
    sc1(SYS_CLOSE, fds[0]);
    sc1(SYS_CLOSE, fds[1]);
    if (rc != 0 && pid > 0) {
        (void)sc2(SYS_KILL, pid, SIGKILL);
        (void)sc4(SYS_WAIT4, pid, 0, 0, 0);
    }
    return rc;
}

void __attribute__((noreturn)) ltp_main(void) {
    print_str("LX30_BOOT_OK\n");

    /* 1. Filesystem & SnapFS */
    run_case("fs_open_rw_lseek", case_fs_open_rw_lseek);
    run_case("fs_trunc_append_pread_pwrite", case_fs_trunc_append_pread_pwrite);
    run_case("fs_readv_writev", case_fs_readv_writev);
    run_case("fs_fstat_statx_getdents64", case_fs_fstat_statx_getdents64);
    run_case("fs_dir_rename_unlink_rmdir", case_fs_dir_rename_unlink_rmdir);
    run_case("fs_parent_dir_paths", case_fs_parent_dir_paths);
    run_case("fs_fchdir", case_fs_fchdir);
    run_case("fs_links_and_xattr", case_fs_links_and_xattr);
    run_case("fs_dev_links", case_fs_dev_links);
    run_case("fs_open_deleted_file", case_fs_open_deleted_file);
    run_case("fs_inotify", case_fs_inotify);
    run_case("fs_fsync_fdatasync", case_fs_fsync_fdatasync);
    run_case("fs_truncate_unlink_large", case_fs_truncate_unlink_large);
    run_case("fs_negative_errnos", case_fs_negative_errnos);

    /* 2. Memory */
    run_case("mm_mmap_anon_demand", case_mm_mmap_anon_demand);
    run_case("mm_mmap_file_private", case_mm_mmap_file_private);
    run_case("mm_shared_file_map", case_mm_shared_file_map);
    run_case("mm_mprotect_munmap", case_mm_mprotect_munmap);
    run_case("mm_brk", case_mm_brk);
    run_case("mm_full_kernel_heap", case_mm_full_kernel_heap);

    /* 3. Descriptors, pipes & event loop */
    run_case("ipc_dup_and_fcntl", case_ipc_dup_and_fcntl);
    run_case("ipc_pipe2", case_ipc_pipe2);
    run_case("ipc_eventfd2", case_ipc_eventfd2);
    run_case("ipc_epoll", case_ipc_epoll);
    run_case("ipc_pty", case_ipc_pty);
    run_case("ipc_unix_socket", case_ipc_unix_socket);
    run_case("ipc_udp_batch", case_ipc_udp_batch);

    /* 4. Processes, threads, futex & signals */
    run_case("proc_fork_cow_wait4", case_proc_fork_cow_wait4);
    run_case("proc_clone3_futex", case_proc_clone3_futex);
    run_case("proc_execve_helper", case_proc_execve_helper);
    run_case("proc_execve_script", case_proc_execve_script);
    run_case("proc_execve_long_args", case_proc_execve_long_args);
    run_case("proc_fork_shared_offset", case_proc_fork_shared_offset);
    run_case("proc_job_control", case_proc_job_control);
    run_case("proc_ids_and_umask", case_proc_ids_and_umask);
    run_case("proc_signals", case_proc_signals);
    run_case("proc_timers", case_proc_timers);
    run_case("proc_restart", case_proc_restart);

    /* 5. Misc & pseudo-fs */
    run_case("misc_ids_session_umask", case_misc_ids_session_umask);
    run_case("misc_uname_prlimit_sysinfo", case_misc_uname_prlimit_sysinfo);
    run_case("misc_clock_getrandom", case_misc_clock_getrandom);
    run_case("misc_pseudofs", case_misc_pseudofs);
    run_case("misc_proc_processes", case_misc_proc_processes);

    print_str("LX30_LTP_SUMMARY: ");
    print_u64(g_passed);
    print_str("/");
    print_u64(g_total);
    print_str(" TPASS\n");

    if (g_passed == g_total) {
        print_str("LX30_SUITE_OK\n");
        /* Retained solely so cvm-hv's existing It02SerialConsoleSink detects completion. */
        print_str("IT02_FIRST_BOOT_MARKER\n");
        sc1(SYS_EXIT_GROUP, 42);
    } else {
        sc1(SYS_EXIT_GROUP, 1);
    }
    __builtin_unreachable();
}

__asm__(
    ".section .text._start,\"ax\",@progbits\n"
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call ltp_main\n"
    "  ud2\n"
    ".text\n");
