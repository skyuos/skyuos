/*
 * Freestanding static x86-64 C /init launcher for LX32 live QEMU runtime builds.
 *
 * Runs whichever workload(s) are staged in the encrypted FS28 SnapFS rootfs:
 *   - gcc   (/work/main.c + /work/calc.c -> /tmp/c_app -> execute)
 *   - pip   (unmodified python3 -m pip install skyu-pkg==0.1.0 -> import & run)
 *   - npm   (unmodified npm install skyu-greet -> node require & run)
 *   - cargo (unmodified cargo build -j 1 fetching skyu_dep 0.1.0 -> execute)
 *   - parallel (unmodified cargo build of several crates, one job per CPU -> execute -> build
 *     again elsewhere, with the compiler in memory)
 */

typedef long i64;
typedef unsigned long u64;
typedef int i32;
typedef unsigned int u32;

#define SYS_READ 0
#define SYS_WRITE 1
#define SYS_CLOSE 3
#define SYS_ACCESS 21
#define SYS_FORK 57
#define SYS_EXECVE 59
#define SYS_WAIT4 61
#define SYS_CHDIR 80
#define SYS_EXIT_GROUP 231
#define SYS_OPENAT 257
#define SYS_MKDIRAT 258
/* Not a Linux call: names the next phase for cvm-hv (PHASE_SYSCALL in time_split.rs). */
#define SYS_NAME_PHASE 0x4c583332

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define F_OK 0

static i64 sys0(i64 nr) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr) : "rcx", "r11", "memory");
    return ret;
}

static i64 sys1(i64 nr, i64 a0) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0) : "rcx", "r11", "memory");
    return ret;
}

static i64 sys2(i64 nr, i64 a0, i64 a1) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1) : "rcx", "r11", "memory");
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

static void cstr_cat(char *dst, u64 cap, const char *a, const char *b, const char *c) {
    u64 p = 0;
    while (a && *a && p + 1 < cap) {
        dst[p++] = *a++;
    }
    while (b && *b && p + 1 < cap) {
        dst[p++] = *b++;
    }
    while (c && *c && p + 1 < cap) {
        dst[p++] = *c++;
    }
    dst[p] = 0;
}

/* Makes cvm-hv report the time of the next command under this label. */
static void name_phase(const char *label) {
    i64 name[3] = {0, 0, 0};
    for (u64 i = 0; i < sizeof(name) && label[i] != 0; i++) {
        ((char *)name)[i] = label[i];
    }
    (void)sys3(SYS_NAME_PHASE, name[0], name[1], name[2]);
}

static i32 read_port(char *out, u64 cap) {
    i64 fd = sys4(SYS_OPENAT, AT_FDCWD, (i64)"/work/port", O_RDONLY, 0);
    if (fd < 0) {
        return -1;
    }
    i64 n = sys3(SYS_READ, fd, (i64)out, (i64)(cap - 1));
    (void)sys1(SYS_CLOSE, fd);
    if (n <= 0) {
        return -1;
    }
    u64 len = (u64)n;
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r' || out[len - 1] == ' ')) {
        len--;
    }
    out[len] = 0;
    return len > 0 ? 0 : -1;
}

static i32 run_child(
    const char *label,
    const char *cwd,
    const char *path,
    char *const argv[],
    char *const envp[]
) {
    puts_stdout("LX32_RUN ");
    puts_stdout(label);
    puts_stdout("\n");
    name_phase(label);

    i64 pid = sys0(SYS_FORK);
    if (pid < 0) {
        puts_stdout("LX32_FAIL fork ");
        puts_stdout(label);
        puts_stdout(" err=");
        put_i64(pid);
        puts_stdout("\n");
        return 1;
    }
    if (pid == 0) {
        if (cwd != (const char *)0) {
            i64 cd = sys1(SYS_CHDIR, (i64)cwd);
            if (cd < 0) {
                puts_stdout("LX32_FAIL chdir ");
                puts_stdout(cwd);
                puts_stdout(" err=");
                put_i64(cd);
                puts_stdout("\n");
                sys1(SYS_EXIT_GROUP, 126);
            }
        }
        i64 rc = sys3(SYS_EXECVE, (i64)path, (i64)argv, (i64)envp);
        puts_stdout("LX32_FAIL execve ");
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
        puts_stdout("LX32_FAIL wait4 ");
        puts_stdout(label);
        puts_stdout(" ret=");
        put_i64(waited);
        puts_stdout("\n");
        return 1;
    }
    i32 sig = status & 0x7f;
    i32 code = (status >> 8) & 0xff;
    if (sig != 0 || code != 0) {
        puts_stdout("LX32_FAIL ");
        puts_stdout(label);
        puts_stdout(" sig=");
        put_i64(sig);
        puts_stdout(" code=");
        put_i64(code);
        puts_stdout("\n");
        return 1;
    }
    return 0;
}

void _start(void) {
    puts_stdout("LX32_INIT_START\n");
    (void)sys3(SYS_MKDIRAT, AT_FDCWD, (i64)"/tmp", 0755);
    (void)sys3(SYS_MKDIRAT, AT_FDCWD, (i64)"/root", 0755);

    char port[16];
    i32 has_port = (read_port(port, sizeof(port)) == 0);
    i32 ran = 0;
    i32 failed = 0;

    /* 1. gcc multi-file C build (header + libm + pthread) */
    if (sys2(SYS_ACCESS, (i64)"/work/main.c", F_OK) == 0) {
        ran++;
        char *gcc_argv[] = {
            "/usr/bin/gcc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-I/work",
            "/work/main.c",
            "/work/calc.c",
            "-lm",
            "-pthread",
            "-o",
            "/tmp/c_app",
            (char *)0,
        };
        char *gcc_envp[] = {
            "HOME=/root",
            "TMPDIR=/tmp",
            "PATH=/usr/bin:/bin",
            (char *)0,
        };
        char *run_argv[] = { "/tmp/c_app", (char *)0 };
        if (run_child("gcc-compile", "/work", "/usr/bin/gcc", gcc_argv, gcc_envp) != 0 ||
            run_child("gcc-run", "/tmp", "/tmp/c_app", run_argv, gcc_envp) != 0) {
            failed++;
        } else {
            puts_stdout("LX32_GCC_PASS\n");
        }
    }

    /* 2. pip install from host-local PyPI simple HTTP index */
    if (sys2(SYS_ACCESS, (i64)"/work/run_pip", F_OK) == 0) {
        ran++;
        if (!has_port) {
            puts_stdout("LX32_FAIL pip missing /work/port\n");
            failed++;
        } else {
            char pypi_url[128];
            cstr_cat(pypi_url, sizeof(pypi_url), "http://192.168.76.2:", port, "/pypi/simple");
            char *pip_argv[] = {
                "/usr/bin/python3.12",
                "-m",
                "pip",
                "install",
                "--no-cache-dir",
                "--no-build-isolation",
                "--index-url",
                pypi_url,
                "--trusted-host",
                "192.168.76.2",
                "skyu-pkg==0.1.0",
                (char *)0,
            };
            char *py_check_argv[] = {
                "/usr/bin/python3.12",
                "-c",
                "import skyu_pkg; assert skyu_pkg.compute(6) == 42; print('LX32_PIP_IMPORT_OK')",
                (char *)0,
            };
            char *py_envp[] = {
                "HOME=/root",
                "TMPDIR=/tmp",
                "PATH=/usr/bin:/bin",
                "PYTHONDONTWRITEBYTECODE=1",
                "PIP_DISABLE_PIP_VERSION_CHECK=1",
                "PYTHONNOUSERSITE=1",
                "PYTHONPATH=/usr/lib/python3.12/site-packages",
                "LD_LIBRARY_PATH=/usr/lib",
                (char *)0,
            };
            if (run_child("pip-install", "/work", "/usr/bin/python3.12", pip_argv, py_envp) != 0 ||
                run_child("pip-verify", "/work", "/usr/bin/python3.12", py_check_argv, py_envp) != 0) {
                failed++;
            } else {
                puts_stdout("LX32_PIP_PASS\n");
            }
        }
    }

    /* 3. npm install from host-local npm HTTP registry */
    if (sys2(SYS_ACCESS, (i64)"/work/npm_app/package.json", F_OK) == 0) {
        ran++;
        if (!has_port) {
            puts_stdout("LX32_FAIL npm missing /work/port\n");
            failed++;
        } else {
            char npm_url[128];
            cstr_cat(npm_url, sizeof(npm_url), "http://192.168.76.2:", port, "/npm");
            char *npm_argv[] = {
                "/usr/bin/node",
                "/usr/lib/node_modules/npm/bin/npm-cli.js",
                "install",
                "--registry",
                npm_url,
                "--cache",
                "/tmp/npm-cache",
                "--no-audit",
                "--no-fund",
                "--prefer-online",
                (char *)0,
            };
            char *node_check_argv[] = {
                "/usr/bin/node",
                "-e",
                "const g = require('/work/npm_app/node_modules/skyu-greet'); if (g.value !== 42 || g.greet('skyu') !== 'hello-skyu-lx32') process.exit(1); console.log('LX32_NPM_REQUIRE_OK');",
                (char *)0,
            };
            char *node_envp[] = {
                "HOME=/root",
                "TMPDIR=/tmp",
                "PATH=/usr/bin:/bin",
                "UV_USE_IO_URING=0",
                "NO_UPDATE_NOTIFIER=1",
                (char *)0,
            };
            if (run_child("npm-install", "/work/npm_app", "/usr/bin/node", npm_argv, node_envp) != 0 ||
                run_child("npm-verify", "/work/npm_app", "/usr/bin/node", node_check_argv, node_envp) != 0) {
                failed++;
            } else {
                puts_stdout("LX32_NPM_PASS\n");
            }
        }
    }

    /* 4. cargo build from host-local Cargo sparse HTTP registry */
    if (sys2(SYS_ACCESS, (i64)"/work/cargo_app/Cargo.toml", F_OK) == 0) {
        ran++;
        char *cargo_argv[] = {
            "/usr/bin/cargo",
            "build",
            "-j",
            "1",
            "--manifest-path",
            "/work/cargo_app/Cargo.toml",
            (char *)0,
        };
        char *cargo_envp[] = {
            "HOME=/root",
            "TMPDIR=/tmp",
            "PATH=/usr/bin:/bin",
            "CARGO_HOME=/tmp/cargo-home",
            "RUSTC=/usr/bin/rustc",
            "RUSTUP_HOME=/tmp/rustup",
            "CARGO_NET_OFFLINE=false",
            "CARGO_TERM_COLOR=never",
            (char *)0,
        };
        char *bin_argv[] = { "/work/cargo_app/target/debug/cargo_app", (char *)0 };
        if (run_child("cargo-build", "/work/cargo_app", "/usr/bin/cargo", cargo_argv, cargo_envp) != 0 ||
            run_child("cargo-run", "/work/cargo_app", "/work/cargo_app/target/debug/cargo_app", bin_argv, cargo_envp) != 0) {
            failed++;
        } else {
            puts_stdout("LX32_CARGO_PASS\n");
        }
    }

    /* 5. cargo build of several crates, with as many jobs as the guest has CPUs */
    if (sys2(SYS_ACCESS, (i64)"/work/parallel_app/Cargo.toml", F_OK) == 0) {
        ran++;
        char *cargo_argv[] = { "/usr/bin/cargo", "build", "--offline", (char *)0 };
        char *cargo_envp[] = {
            "HOME=/root",
            "TMPDIR=/tmp",
            "PATH=/usr/bin:/bin",
            "CARGO_HOME=/tmp/cargo-home",
            "RUSTC=/usr/bin/rustc",
            "RUSTUP_HOME=/tmp/rustup",
            "CARGO_TERM_COLOR=never",
            (char *)0,
        };
        char *warm_argv[] = {
            "/usr/bin/cargo", "build", "--offline", "--target-dir", "/work/warm", (char *)0,
        };
        char *bin_argv[] = { "/work/parallel_app/target/debug/app", (char *)0 };
        if (run_child("parallel-build", "/work/parallel_app", "/usr/bin/cargo", cargo_argv, cargo_envp) != 0 ||
            run_child("parallel-run", "/work/parallel_app", bin_argv[0], bin_argv, cargo_envp) != 0 ||
            run_child("parallel-build-warm", "/work/parallel_app", "/usr/bin/cargo", warm_argv, cargo_envp) != 0) {
            failed++;
        } else {
            puts_stdout("LX32_PARALLEL_PASS\n");
        }
    }

    if (ran == 0) {
        puts_stdout("LX32_FAIL no workload found in rootfs\n");
        sys1(SYS_EXIT_GROUP, 2);
    }
    if (failed != 0) {
        puts_stdout("LX32_SUITE_FAIL\n");
        sys1(SYS_EXIT_GROUP, 1);
    }
    puts_stdout("LX32_SUITE_OK\n");
    puts_stdout("IT02_FIRST_BOOT_MARKER\n");
    sys1(SYS_EXIT_GROUP, 42);
    for (;;) {}
}
