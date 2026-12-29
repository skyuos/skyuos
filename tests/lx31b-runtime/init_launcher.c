/*
 * Freestanding static x86-64 C /init launcher for LX31b QEMU smoke tests.
 *
 * Launches unmodified /usr/bin/python3.12 and/or /usr/bin/node
 * depending on which runtime(s) are present in the encrypted FS28 SnapFS rootfs.
 */

typedef long i64;
typedef unsigned long u64;
typedef int i32;
typedef unsigned int u32;

#define SYS_WRITE 1
#define SYS_ACCESS 21
#define SYS_FORK 57
#define SYS_EXECVE 59
#define SYS_WAIT4 61
#define SYS_EXIT_GROUP 231

#define F_OK 0

static i64 sys0(i64 nr) {
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr)
                     : "rcx", "r11", "memory");
    return ret;
}

static i64 sys1(i64 nr, i64 a0) {
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0)
                     : "rcx", "r11", "memory");
    return ret;
}

static i64 sys2(i64 nr, i64 a0, i64 a1) {
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1)
                     : "rcx", "r11", "memory");
    return ret;
}

static i64 sys3(i64 nr, i64 a0, i64 a1, i64 a2) {
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                     : "rcx", "r11", "memory");
    return ret;
}

static i64 sys4(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3) {
    i64 ret;
    register i64 r10 __asm__("r10") = a3;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

static u64 cstr_len(const char *s) {
    u64 n = 0;
    while (s[n] != 0) {
        n++;
    }
    return n;
}

static void puts_stdout(const char *s) {
    (void)sys3(SYS_WRITE, 1, (i64)s, (i64)cstr_len(s));
}

static void put_i64(i64 v) {
    char buf[24];
    u64 pos = 0;
    u64 uv;
    if (v < 0) {
        buf[pos++] = '-';
        uv = (u64)(-(v + 1)) + 1;
    } else {
        uv = (u64)v;
    }
    char digits[20];
    u64 d = 0;
    if (uv == 0) {
        digits[d++] = '0';
    } else {
        while (uv > 0) {
            digits[d++] = (char)('0' + (uv % 10));
            uv /= 10;
        }
    }
    while (d > 0) {
        buf[pos++] = digits[--d];
    }
    (void)sys3(SYS_WRITE, 1, (i64)buf, (i64)pos);
}

static i32 run_child(const char *label, const char *path, char *const argv[], char *const envp[]) {
    puts_stdout("LX31B_RUN ");
    puts_stdout(label);
    puts_stdout("\n");

    i64 pid = sys0(SYS_FORK);
    if (pid < 0) {
        puts_stdout("LX31B_FAIL fork ");
        puts_stdout(label);
        puts_stdout(" err=");
        put_i64(pid);
        puts_stdout("\n");
        return 1;
    }
    if (pid == 0) {
        i64 rc = sys3(SYS_EXECVE, (i64)path, (i64)argv, (i64)envp);
        puts_stdout("LX31B_FAIL execve ");
        puts_stdout(label);
        puts_stdout(" err=");
        put_i64(rc);
        puts_stdout("\n");
        sys1(SYS_EXIT_GROUP, 127);
        for (;;) {}
    }
    i32 status = 0;
    i64 waited = sys4(SYS_WAIT4, pid, (i64)&status, 0, 0);
    if (waited != pid) {
        puts_stdout("LX31B_FAIL wait4 ");
        puts_stdout(label);
        puts_stdout(" ret=");
        put_i64(waited);
        puts_stdout("\n");
        return 1;
    }
    i32 sig = status & 0x7f;
    i32 code = (status >> 8) & 0xff;
    if (sig != 0 || code != 0) {
        puts_stdout("LX31B_FAIL ");
        puts_stdout(label);
        puts_stdout(" sig=");
        put_i64(sig);
        puts_stdout(" code=");
        put_i64(code);
        puts_stdout("\n");
        return 1;
    }
    puts_stdout("LX31B_PASS ");
    puts_stdout(label);
    puts_stdout("\n");
    return 0;
}

void _start(void) {
    puts_stdout("LX31B_INIT_START\n");
    i32 ran = 0;
    i32 failed = 0;

    const char *py_bin = (char *)0;
    if (sys2(SYS_ACCESS, (i64)"/usr/bin/python3", F_OK) == 0) {
        py_bin = "/usr/bin/python3";
    } else if (sys2(SYS_ACCESS, (i64)"/usr/bin/python3.12", F_OK) == 0) {
        py_bin = "/usr/bin/python3.12";
    }
    if (py_bin != (char *)0) {
        char *py_argv[] = {
            (char *)py_bin,
            "-S",
            "/smoke/py_smoke.py",
            (char *)0,
        };
        char *py_envp[] = {
            "HOME=/",
            "PYTHONHOME=/usr",
            "PATH=/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE=1",
            (char *)0,
        };
        ran++;
        if (run_child("python3", py_bin, py_argv, py_envp) != 0) {
            failed++;
        }
    }

    if (sys2(SYS_ACCESS, (i64)"/usr/bin/node", F_OK) == 0) {
        char *node_argv[] = {
            "/usr/bin/node",
            "/smoke/node_smoke.js",
            (char *)0,
        };
        char *node_envp[] = {
            "HOME=/",
            "PATH=/usr/bin:/bin",
            "UV_USE_IO_URING=0",
            (char *)0,
        };
        ran++;
        if (run_child("node22", "/usr/bin/node", node_argv, node_envp) != 0) {
            failed++;
        }
    }

    if (ran == 0) {
        puts_stdout("LX31B_FAIL no runtime found in rootfs\n");
        sys1(SYS_EXIT_GROUP, 2);
    }
    if (failed != 0) {
        puts_stdout("LX31B_SUITE_FAIL\n");
        sys1(SYS_EXIT_GROUP, 1);
    }
    puts_stdout("LX31B_SUITE_OK\n");
    puts_stdout("IT02_FIRST_BOOT_MARKER\n");
    sys1(SYS_EXIT_GROUP, 42);
    for (;;) {}
}
