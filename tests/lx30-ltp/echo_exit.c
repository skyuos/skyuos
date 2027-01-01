/* Minimal static x86-64 helper invoked via execve("/bin/echo_exit", ...) by LX30 LTP subset. */

typedef unsigned long size_t;
typedef long ssize_t;

#define SYS_WRITE      1
#define SYS_EXIT_GROUP 231

static inline long sys3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory");
    return ret;
}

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

static void write_str(const char *s) {
    (void)sys3(SYS_WRITE, 1, (long)s, (long)c_strlen(s));
}

void __attribute__((noreturn)) echo_exit_main(unsigned long *sp) {
    unsigned long argc = sp[0];
    const char **argv = (const char **)(sp + 1);
    const char **envp = argv + argc + 1;

    int arg_ok = (argc >= 2 && c_streq(argv[1], "skyuos"));
    /* These arguments are the longest that there can be. */
    for (unsigned long i = 2; i < argc; i++) {
        if (argv[i][0] == 'x' && c_strlen(argv[i]) != 128 * 1024 - 1) {
            arg_ok = 0;
        }
    }
    int env_ok = 0;
    for (unsigned long i = 0; envp[i] != (const char *)0; i++) {
        if (c_streq(envp[i], "LX30_ENV=ok")) {
            env_ok = 1;
            break;
        }
    }

    if (arg_ok && env_ok) {
        write_str("ECHO_EXIT_OK\n");
        sys3(SYS_EXIT_GROUP, 73, 0, 0);
    } else {
        write_str("ECHO_EXIT_BAD_ARGS_OR_ENV\n");
        sys3(SYS_EXIT_GROUP, 99, 0, 0);
    }
    __builtin_unreachable();
}

__asm__(
    ".section .text._start,\"ax\",@progbits\n"
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call echo_exit_main\n"
    "  ud2\n"
    ".text\n");
