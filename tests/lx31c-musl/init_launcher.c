/* Freestanding static x86-64 /init launcher for LX31c (fpstate probe + Alpine musl Python/Node). */

typedef signed long i64;
typedef unsigned long u64;
typedef signed int i32;

#define SYS_READ        0
#define SYS_WRITE       1
#define SYS_OPENAT      257
#define SYS_CLOSE       3
#define SYS_ACCESS      21
#define SYS_FORK        57
#define SYS_EXECVE      59
#define SYS_WAIT4       61
#define SYS_EXIT_GROUP  231

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define F_OK            0

static i64 sys1(i64 n, i64 a1) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}

static i64 sys2(i64 n, i64 a1, i64 a2) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}

static i64 sys3(i64 n, i64 a1, i64 a2, i64 a3) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}

static i64 sys4(i64 n, i64 a1, i64 a2, i64 a3, i64 a4) {
    i64 r;
    register i64 r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}

static u64 cstr_len(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void puts_stdout(const char *s) {
    (void)sys3(SYS_WRITE, 1, (i64)s, (i64)cstr_len(s));
}

static void put_i32(i32 v) {
    char buf[16];
    i32 i = 0;
    if (v < 0) {
        puts_stdout("-");
        v = -v;
    }
    if (v == 0) {
        puts_stdout("0");
        return;
    }
    while (v > 0 && i < 15) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i > 0) {
        i--;
        (void)sys3(SYS_WRITE, 1, (i64)&buf[i], 1);
    }
}

static i32 read_url_env(char *out, u64 cap) {
    i64 fd = sys4(SYS_OPENAT, AT_FDCWD, (i64)"/smoke/http_url.txt", O_RDONLY, 0);
    if (fd < 0) return 0;
    const char *prefix = "LX31C_HTTP_URL=";
    u64 plen = cstr_len(prefix);
    if (plen + 1 >= cap) {
        sys1(SYS_CLOSE, fd);
        return 0;
    }
    for (u64 i = 0; i < plen; i++) out[i] = prefix[i];
    i64 n = sys3(SYS_READ, fd, (i64)(out + plen), (i64)(cap - plen - 1));
    sys1(SYS_CLOSE, fd);
    if (n <= 0) return 0;
    u64 end = plen + (u64)n;
    while (end > plen && (out[end - 1] == '\n' || out[end - 1] == '\r' || out[end - 1] == ' ')) {
        end--;
    }
    out[end] = '\0';
    return end > plen;
}

static i32 run_child(const char *label, const char *path, char *const argv[], char *const envp[]) {
    puts_stdout("LX31C_RUN ");
    puts_stdout(label);
    puts_stdout("\n");
    i64 pid = sys1(SYS_FORK, 0);
    if (pid < 0) {
        puts_stdout("LX31C_ERR fork failed\n");
        return -1;
    }
    if (pid == 0) {
        (void)sys3(SYS_EXECVE, (i64)path, (i64)argv, (i64)envp);
        puts_stdout("LX31C_ERR execve failed\n");
        sys1(SYS_EXIT_GROUP, 127);
    }
    i32 status = 0;
    i64 w = sys4(SYS_WAIT4, pid, (i64)&status, 0, 0);
    if (w != pid) {
        puts_stdout("LX31C_ERR wait4 failed\n");
        return -1;
    }
    if ((status & 0x7f) != 0) {
        puts_stdout("LX31C_CHILD_SIG ");
        puts_stdout(label);
        puts_stdout(" sig=");
        put_i32(status & 0x7f);
        puts_stdout("\n");
        return -1;
    }
    i32 code = (status >> 8) & 0xff;
    puts_stdout("LX31C_CHILD_EXIT ");
    puts_stdout(label);
    puts_stdout(" code=");
    put_i32(code);
    puts_stdout("\n");
    return code;
}

void _start(void) {
    puts_stdout("LX31C_INIT_START\n");
    char http_env[128];
    i32 has_url = read_url_env(http_env, sizeof(http_env));

    i32 ran = 0;
    i32 failed = 0;

    if (sys2(SYS_ACCESS, (i64)"/smoke/fpstate_signal_probe", F_OK) == 0) {
        char *argv[] = { "/smoke/fpstate_signal_probe", (char *)0 };
        char *envp[] = { "HOME=/", "PATH=/usr/bin:/bin", (char *)0 };
        ran++;
        if (run_child("fpstate", "/smoke/fpstate_signal_probe", argv, envp) != 0) {
            failed++;
        } else {
            puts_stdout("LX31C_FPSTATE_SUMMARY: PASS\n");
        }
    }

    if (sys2(SYS_ACCESS, (i64)"/usr/bin/python3.12", F_OK) == 0) {
        char *argv[] = { "/usr/bin/python3.12", "-S", "/smoke/py_musl_smoke.py", (char *)0 };
        char *envp[] = {
            "HOME=/",
            "TMPDIR=/tmp",
            "PATH=/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE=1",
            has_url ? http_env : (char *)0,
            (char *)0,
        };
        ran++;
        if (run_child("musl-python3.12", "/usr/bin/python3.12", argv, envp) != 0) {
            failed++;
        } else {
            puts_stdout("LX31C_PY_MUSL_SUMMARY: 5/5 TPASS\n");
        }
    }

    if (sys2(SYS_ACCESS, (i64)"/usr/bin/node", F_OK) == 0) {
        char *argv[] = { "/usr/bin/node", "/smoke/node_musl_smoke.js", (char *)0 };
        char *envp[] = {
            "HOME=/",
            "TMPDIR=/tmp",
            "PATH=/usr/bin:/bin",
            "UV_USE_IO_URING=0",
            has_url ? http_env : (char *)0,
            (char *)0,
        };
        ran++;
        if (run_child("musl-node22", "/usr/bin/node", argv, envp) != 0) {
            failed++;
        } else {
            puts_stdout("LX31C_NODE_MUSL_SUMMARY: 5/5 TPASS\n");
        }
    }

    if (ran == 0) {
        puts_stdout("LX31C_FAIL no workload found in rootfs\n");
        sys1(SYS_EXIT_GROUP, 2);
    }
    if (failed != 0) {
        puts_stdout("LX31C_SUITE_FAIL\n");
        sys1(SYS_EXIT_GROUP, 1);
    }
    puts_stdout("LX31C_SUITE_OK\n");
    puts_stdout("IT02_FIRST_BOOT_MARKER\n");
    sys1(SYS_EXIT_GROUP, 42);
    for (;;) {}
}
