/*
 * A stress test for guests with several vCPUs. It runs as `init` and is linked statically.
 *
 * Usage: init [CPUS [SECONDS]]
 *
 * Threads change the address space, fork, send signals and start programs, while other threads run
 * user code on the other vCPUs. Each case prints `SMP_CASE <name>: PASS` or `FAIL (...)`. Most
 * cases also work with one vCPU, and then only show that the threads take turns.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096UL
#define MAX_THREADS 16

static int cpus;
#ifndef CASE_SECONDS
#define CASE_SECONDS 1
#endif
static double seconds = CASE_SECONDS;
static atomic_bool stop;
static char failure[200];
static atomic_flag has_failure = ATOMIC_FLAG_INIT;

/* Keeps the first failure of a case. */
static void fail(const char *format, ...)
{
	if (atomic_flag_test_and_set(&has_failure))
		return;
	va_list args;
	va_start(args, format);
	vsnprintf(failure, sizeof(failure), format, args);
	va_end(args);
	atomic_store(&stop, true);
}

#define CHECK(condition) \
	do { \
		if (!(condition)) \
			fail("line %d: %s, errno %d", __LINE__, #condition, errno); \
	} while (0)

static double now(void)
{
	struct timespec time;
	clock_gettime(CLOCK_MONOTONIC, &time);
	return time.tv_sec + time.tv_nsec / 1e9;
}

static void *map_pages(size_t count)
{
	void *pages = mmap(NULL, count * PAGE, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pages == MAP_FAILED) {
		fail("no memory");
		exit(1);
	}
	return pages;
}

struct job {
	pthread_t thread;
	void (*run)(int index);
	int index;
};

static struct job jobs[MAX_THREADS];

static void *start_job(void *job)
{
	((struct job *)job)->run(((struct job *)job)->index);
	return NULL;
}

/* Calls `run` in `count` threads with the numbers from 0. */
static void start_threads(int count, void (*run)(int))
{
	atomic_store(&stop, false);
	for (int i = 0; i < count; i++) {
		jobs[i].run = run;
		jobs[i].index = i;
		if (pthread_create(&jobs[i].thread, NULL, start_job, &jobs[i]) != 0) {
			fail("no thread");
			exit(1);
		}
	}
}

static void join_threads(int count)
{
	for (int i = 0; i < count; i++)
		pthread_join(jobs[i].thread, NULL);
}

static void wait_until_end(void)
{
	double end = now() + seconds;
	while (now() < end && !atomic_load(&stop))
		usleep(5000);
	atomic_store(&stop, true);
}

/* Runs `count` threads that end soon after `stop` is set. */
static void run_for_a_while(int count, void (*run)(int))
{
	start_threads(count, run);
	wait_until_end();
	join_threads(count);
}

/* ---- Threads run at the same time ---- */

static atomic_int ping;

/* The threads pass a number around without any system call. If they only take turns, each step takes
 * a time slice of 2 ms. Otherwise there are millions in a second. */
static void pass_number(int index)
{
	while (!atomic_load(&stop)) {
		int value = atomic_load(&ping);
		if (value % cpus == index)
			atomic_store(&ping, value + 1);
	}
}

static void threads_run_in_parallel(void)
{
	int steps = 0;
	/* On a busy machine, the vCPUs may not always run at the same time. */
	for (int i = 0; i < 20; i++) {
		atomic_store(&ping, 0);
		run_for_a_while(cpus, pass_number);
		steps = atomic_load(&ping);
		if (cpus == 1 || steps >= 2000 * seconds)
			return;
	}
	fail("only %d steps", steps);
}

/* ---- CPU numbers and affinity ---- */

static void stay_on_cpu(int index)
{
	cpu_set_t set;
	while (!atomic_load(&stop)) {
		for (int cpu = 0; cpu < cpus; cpu++) {
			unsigned int got = -1;
			CPU_ZERO(&set);
			CPU_SET((cpu + index) % cpus, &set);
			CHECK(sched_setaffinity(0, sizeof(set), &set) == 0);
			for (int i = 0; i < 100; i++) {
				syscall(SYS_getcpu, &got, NULL, NULL);
				CHECK(got == (unsigned int)(cpu + index) % cpus);
				CHECK(sched_getcpu() == (cpu + index) % cpus);
			}
		}
	}
}

static void cpu_numbers(void)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CHECK(sched_getaffinity(0, sizeof(set), &set) == 0);
	if (CPU_COUNT(&set) != cpus)
		fail("%d CPUs, not %d", CPU_COUNT(&set), cpus);
	CHECK(sysconf(_SC_NPROCESSORS_ONLN) == cpus);
	run_for_a_while(2 * cpus, stay_on_cpu);
	CPU_ZERO(&set);
	errno = 0;
	CHECK(sched_setaffinity(0, sizeof(set), &set) == -1 && errno == EINVAL);
}

/* ---- Mutexes and condition variables ---- */

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static long in_mutex, done[MAX_THREADS];
static int turn;

static void count_with_mutex(int index)
{
	while (!atomic_load(&stop)) {
		pthread_mutex_lock(&mutex);
		in_mutex++;
		pthread_mutex_unlock(&mutex);
		done[index]++;
	}
}

static void take_turns(int index)
{
	pthread_mutex_lock(&mutex);
	while (!atomic_load(&stop)) {
		if (turn % (2 * cpus) == index) {
			turn++;
			pthread_cond_broadcast(&changed);
		} else {
			struct timespec end;
			clock_gettime(CLOCK_REALTIME, &end);
			end.tv_sec += 20;
			int error = pthread_cond_timedwait(&changed, &mutex, &end);
			if (error == ETIMEDOUT)
				fail("a wake-up is lost at turn %d", turn);
		}
	}
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
}

static void mutexes(void)
{
	in_mutex = 0;
	memset(done, 0, sizeof(done));
	run_for_a_while(2 * cpus, count_with_mutex);
	long sum = 0;
	for (int i = 0; i < 2 * cpus; i++)
		sum += done[i];
	if (sum != in_mutex)
		fail("%ld steps, but counted %ld", sum, in_mutex);
	turn = 0;
	start_threads(2 * cpus, take_turns);
	wait_until_end();
	pthread_mutex_lock(&mutex);
	pthread_cond_broadcast(&changed);
	pthread_mutex_unlock(&mutex);
	join_threads(2 * cpus);
	if (turn < 10)
		fail("only %d turns", turn);
}

/* ---- Changes of the address space ---- */

static _Atomic(atomic_long *) shared_page;

/* Thread 0 replaces the page that the others write to. Its old memory goes to a new mapping, where
 * nobody may write with what the TLB of a vCPU still has. */
static void replace_page(int index)
{
	atomic_long *page;
	if (index != 0) {
		while (!atomic_load(&stop))
			if ((page = atomic_load(&shared_page)))
				for (int i = 0; i < 1000; i++)
					atomic_fetch_add(page + index, 1);
		return;
	}
	page = map_pages(1);
	atomic_store(&shared_page, page);
	while (!atomic_load(&stop)) {
		usleep(100);
		CHECK(madvise(page, PAGE, MADV_DONTNEED) == 0);
		size_t count = 4;
		long *fresh = map_pages(count);
		for (int round = 0; round < 20; round++)
			for (size_t i = 0; i < count * PAGE / sizeof(long); i++)
				if (((volatile long *)fresh)[i] != 0) {
					fail("a write to a page that is gone");
					round = 20;
					break;
				}
		CHECK(munmap(fresh, count * PAGE) == 0);
	}
}

/* Writes to a page until that ends the process. */
static void write_to_page(int index)
{
	while (atomic_load(&shared_page))
		atomic_fetch_add(atomic_load(&shared_page) + index, 1);
}

/* A thread that writes to a page all the time must notice that the page is read-only. */
static void protect_page(void)
{
	double end = now() + seconds;
	int rounds = 0;
	while (now() < end && !atomic_load(&stop)) {
		pid_t pid = fork();
		if (pid == 0) {
			atomic_long *page = map_pages(1);
			atomic_store(&shared_page, page);
			start_threads(cpus, write_to_page);
			for (int i = 0; i < cpus; i++)
				while (atomic_load(page + i) == 0)
					sched_yield();
			if (mprotect(page, PAGE, PROT_READ) != 0)
				_exit(2);
			long value = atomic_load(page);
			sleep(5);
			_exit(atomic_load(page) == value ? 3 : 4);
		}
		int status = 0;
		CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV)
			fail("child status %#x", status);
		rounds++;
	}
	CHECK(rounds > 0);
}

/* The memory of a removed mapping goes to other threads, which must see only zeros and what they
 * wrote. */
static void reuse_memory(int index)
{
	for (unsigned long round = 1; !atomic_load(&stop); round++) {
		size_t count = 1 + round % 24;
		unsigned long *pages = map_pages(count);
		for (size_t i = 0; i < count; i++) {
			unsigned long *page = pages + i * PAGE / sizeof(long);
			for (size_t j = 0; j < 4; j++)
				CHECK(page[j * 100] == 0);
			page[0] = page[100] = page[200] = page[300] = round * 100 + index;
		}
		if (round % 3 == 0)
			CHECK(madvise(pages, PAGE, MADV_DONTNEED) == 0 && pages[0] == 0);
		for (size_t i = round % 3 == 0; i < count; i++) {
			unsigned long *page = pages + i * PAGE / sizeof(long);
			for (size_t j = 0; j < 4; j++)
				if (page[j * 100] != round * 100 + index)
					fail("thread %d has lost a write", index);
		}
		CHECK(munmap(pages, count * PAGE) == 0);
	}
}

static void address_space(void)
{
	run_for_a_while(2 * cpus, replace_page);
	atomic_store(&stop, false);
	protect_page();
	run_for_a_while(2 * cpus, reuse_memory);
}

/* All threads touch the same new pages at once, and each write must stay. */
static atomic_long *_Atomic crowd;
static pthread_barrier_t barrier;

static void touch_together(int index)
{
	for (int round = 0; round < 40; round++) {
		if (index == 0)
			atomic_store(&crowd, map_pages(32));
		pthread_barrier_wait(&barrier);
		atomic_long *pages = atomic_load(&crowd);
		for (size_t i = 0; i < 32; i++)
			atomic_fetch_add(pages + i * PAGE / sizeof(long), 1);
		pthread_barrier_wait(&barrier);
		if (index == 0) {
			for (size_t i = 0; i < 32; i++)
				CHECK(atomic_load(pages + i * PAGE / sizeof(long)) == 2 * cpus);
			CHECK(munmap(pages, 32 * PAGE) == 0);
		}
		pthread_barrier_wait(&barrier);
	}
}

static void faults_on_one_page(void)
{
	pthread_barrier_init(&barrier, NULL, 2 * cpus);
	start_threads(2 * cpus, touch_together);
	join_threads(2 * cpus);
	pthread_barrier_destroy(&barrier);
}

/* ---- fork ---- */

static struct {
	_Alignas(PAGE) atomic_long first;
	_Alignas(PAGE) atomic_long second;
} pair[4];

/* Writes `first` and then `second`, so `second` is never ahead. */
static void write_pair(int index)
{
	for (long value = 1; !atomic_load(&stop); value++) {
		atomic_store(&pair[index].first, value);
		atomic_store(&pair[index].second, value);
	}
}

static int check_pairs(int count)
{
	for (int i = 0; i < count; i++) {
		long second = atomic_load(&pair[i].second);
		long first = atomic_load(&pair[i].first);
		if (first != second && first != second + 1)
			return 2;
		/* The parent goes on with its own copy. */
		for (int j = 0; j < 3000; j++)
			if (atomic_load(&pair[i].first) != first)
				return 3;
		atomic_store(&pair[i].first, -1);
		if (atomic_load(&pair[i].first) != -1)
			return 4;
	}
	return 0;
}

static void fork_while_others_write(void)
{
	int writers = cpus > 1 ? cpus - 1 : 1;
	start_threads(writers, write_pair);
	double end = now() + 2 * seconds;
	int forks = 0;
	while (now() < end && !atomic_load(&stop)) {
		pid_t pid = fork();
		if (pid == 0)
			_exit(check_pairs(writers));
		int status = -1;
		CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
		if (status != 0)
			fail("child status %#x", status);
		forks++;
	}
	atomic_store(&stop, true);
	join_threads(writers);
	CHECK(forks > 0);
}

/* ---- Stopped processes ---- */

static atomic_long *counters; /* In shared memory. */

static void count_up(int index)
{
	for (;;)
		atomic_fetch_add(&counters[index * 8], 1);
}

/* No thread of a process runs after its parent has seen that it has stopped, until it goes on. */
static void stopped_processes(void)
{
	counters = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(counters != MAP_FAILED);
	long before[MAX_THREADS] = {0};
	pid_t pid = fork();
	if (pid == 0) {
		start_threads(cpus, count_up);
		for (;;)
			pause();
	}
	CHECK(pid > 0);
	double end = now() + seconds;
	int status, stops = 0;
	while (now() < end && !atomic_load(&stop)) {
		double limit = now() + 20;
		for (int i = 0; i < cpus; i++) {
			while (atomic_load(&counters[i * 8]) == before[i] && !atomic_load(&stop)) {
				if (now() > limit)
					fail("thread %d doesn't go on", i);
				usleep(100);
			}
		}
		CHECK(kill(pid, SIGSTOP) == 0);
		CHECK(waitpid(pid, &status, WUNTRACED) == pid);
		CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
		for (int i = 0; i < cpus; i++)
			before[i] = atomic_load(&counters[i * 8]);
		usleep(100);
		for (int i = 0; i < cpus; i++)
			if (atomic_load(&counters[i * 8]) != before[i])
				fail("thread %d runs in a stopped process", i);
		CHECK(kill(pid, SIGCONT) == 0);
		CHECK(waitpid(pid, &status, WCONTINUED) == pid && WIFCONTINUED(status));
		stops++;
	}
	CHECK(stops > 0);
	CHECK(kill(pid, SIGKILL) == 0);
	CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status));
	CHECK(munmap(counters, PAGE) == 0);
}

/* ---- Signals ---- */

static atomic_long signals_seen[MAX_THREADS];
static __thread int my_index;

static void count_signal(int sig)
{
	(void)sig;
	atomic_fetch_add(&signals_seen[my_index], 1);
}

static void spin_with_signals(int index)
{
	my_index = index;
	unsigned long value = index;
	while (!atomic_load(&stop))
		value = value * 3 + 1;
	atomic_store((atomic_ulong *)&done[index], value);
}

static void signals_to_running_threads(void)
{
	struct sigaction action = {.sa_handler = count_signal};
	sigaction(SIGUSR1, &action, NULL);
	for (int i = 0; i < MAX_THREADS; i++)
		atomic_store(&signals_seen[i], 0);
	start_threads(cpus, spin_with_signals);
	usleep(20000);
	double end = now() + seconds;
	while (now() < end && !atomic_load(&stop)) {
		for (int i = 0; i < cpus; i++) {
			long before = atomic_load(&signals_seen[i]);
			CHECK(pthread_kill(jobs[i].thread, SIGUSR1) == 0);
			double limit = now() + 10;
			while (atomic_load(&signals_seen[i]) == before && now() < limit)
				sched_yield();
			if (atomic_load(&signals_seen[i]) == before)
				fail("a signal is lost");
		}
	}
	atomic_store(&stop, true);
	join_threads(cpus);
}

/* ---- The end of threads and processes ---- */

static void spin_forever(int index)
{
	(void)index;
	for (;;)
		atomic_fetch_add(&ping, 1);
}

static void end_while_threads_run(void)
{
	double end = now() + 2 * seconds;
	for (int round = 0; now() < end && !atomic_load(&stop); round++) {
		fflush(stdout);
		pid_t pid = fork();
		if (pid == 0) {
			start_threads(cpus, spin_forever);
			usleep(round % 5 * 700);
			switch (round % 4) {
			case 0:
				exit(7);
			case 1:
				raise(SIGKILL);
				break;
			case 2:
				execl("/proc/self/exe", "init", "exit", "7", NULL);
				break;
			default:
				/* The parent kills it. */
				spin_forever(0);
			}
			_exit(1);
		}
		int status = -1;
		CHECK(pid > 0);
		if (round % 4 == 3) {
			usleep(round % 7 * 500);
			CHECK(kill(pid, SIGKILL) == 0);
		}
		CHECK(waitpid(pid, &status, 0) == pid);
		bool killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
		bool exited = WIFEXITED(status) && WEXITSTATUS(status) == 7;
		if (!(round % 2 == 1 ? killed : exited))
			fail("round %d: status %#x", round, status);
	}
}

static void *return_index(void *index)
{
	return index;
}

static void many_short_threads(int index)
{
	while (!atomic_load(&stop)) {
		pthread_t thread;
		void *result = NULL;
		int error = pthread_create(&thread, NULL, return_index, (void *)(long)(index + 1));
		if (error) {
			fail("pthread_create: %d", error);
			return;
		}
		pthread_join(thread, &result);
		CHECK((long)result == index + 1);
	}
}

static void short_threads(void)
{
	run_for_a_while(2 * cpus, many_short_threads);
}

static pthread_mutex_t robust;

static void *end_with_mutex(void *arg)
{
	(void)arg;
	int error = pthread_mutex_lock(&robust);
	if (error == EOWNERDEAD)
		pthread_mutex_consistent(&robust);
	else if (error)
		fail("robust mutex: %d", error);
	return NULL;
}

static void robust_mutexes(void)
{
	pthread_mutexattr_t attributes;
	pthread_mutexattr_init(&attributes);
	pthread_mutexattr_setrobust(&attributes, PTHREAD_MUTEX_ROBUST);
	pthread_mutex_init(&robust, &attributes);
	double end = now() + seconds;
	while (now() < end && !atomic_load(&stop)) {
		pthread_t threads[8];
		for (int i = 0; i < 8; i++)
			CHECK(pthread_create(&threads[i], NULL, end_with_mutex, NULL) == 0);
		for (int i = 0; i < 8; i++)
			pthread_join(threads[i], NULL);
		int error = pthread_mutex_lock(&robust);
		if (error != EOWNERDEAD)
			fail("the last owner has died, but the result is %d", error);
		pthread_mutex_consistent(&robust);
		pthread_mutex_unlock(&robust);
	}
}

/* ---- Code in memory that stays writable ---- */

static unsigned char *code;

/* Programs with a JIT compiler do this. The functions of all threads are on one page, which the
 * kernel makes either writable or executable. After a fork, the next write copies it. */
static void run_new_code(int index)
{
	unsigned char *function = code + 64 * index;
	for (int round = 0; !atomic_load(&stop); round++) {
		int value = MAX_THREADS * round + index;
		function[0] = 0xb8; /* mov $value, %eax */
		memcpy(function + 1, &value, sizeof(value));
		function[5] = 0xc3; /* ret */
		int result = ((int (*)(void))function)();
		if (result != value) {
			unsigned char stored[4];
			for (int i = 0; i < 4; i++)
				stored[i] = ((volatile unsigned char *)function)[1 + i];
			int in_memory;
			memcpy(&in_memory, stored, sizeof(stored));
			fail("thread %d: %d instead of %d, and the memory has %d", index, result, value,
			     in_memory);
		}
		if (index == 0 && round % 16 == 0) {
			pid_t pid = fork();
			if (pid == 0)
				_exit(((int (*)(void))function)() == value ? 0 : 1);
			int status = -1;
			CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0);
		}
	}
}

static void code_in_writable_memory(void)
{
	int prot = PROT_READ | PROT_WRITE | PROT_EXEC;
	code = map_pages(1);
	CHECK(mprotect(code, PAGE, prot) == 0);
	run_for_a_while(2 * cpus, run_new_code);
	CHECK(munmap(code, PAGE) == 0);

	/* The page of a shared file mapping stays the same after a fork. */
	int fd = open("/tmp-smp-code", O_CREAT | O_TRUNC | O_RDWR, 0700);
	CHECK(fd >= 0 && ftruncate(fd, PAGE) == 0 && unlink("/tmp-smp-code") == 0);
	code = mmap(NULL, PAGE, prot, MAP_SHARED, fd, 0);
	CHECK(close(fd) == 0);
	if (code == MAP_FAILED) {
		fail("mmap of a file: %s", strerror(errno));
		return;
	}
	run_for_a_while(2 * cpus, run_new_code);
	CHECK(munmap(code, PAGE) == 0);
}

/* ---- Vector registers ---- */

static void keep_registers(int index)
{
	typedef unsigned long vector __attribute__((vector_size(16)));
	unsigned long pattern = 0x0101010101010101UL * (index + 1);
	for (long round = 0; !atomic_load(&stop); round++) {
		register vector a asm("xmm6") = {pattern, ~pattern};
		register vector b asm("xmm15") = {pattern + round, round};
		for (int i = 0; i < 20000; i++)
			asm volatile("" : "+x"(a), "+x"(b));
		if (round % 64 == 0)
			/* The registers also survive a system call. */
			asm volatile("syscall" : "+x"(a), "+x"(b)
				     : "a"(SYS_sched_yield) : "rcx", "r11", "memory");
		vector x = a, y = b;
		if (x[0] != pattern || x[1] != ~pattern || y[0] != pattern + round ||
		    y[1] != (unsigned long)round)
			fail("thread %d has other registers", index);
	}
}

static void vector_registers(void)
{
	run_for_a_while(4 * cpus > MAX_THREADS ? MAX_THREADS : 4 * cpus, keep_registers);
}

/* ---- Files and pipes ---- */

static void use_files(int index)
{
	char name[32], block[6000], copy[6000];
	snprintf(name, sizeof(name), "/tmp-smp-%d", index);
	for (int round = 0; !atomic_load(&stop); round++) {
		memset(block, 'a' + (round + index) % 26, sizeof(block));
		int fd = open(name, O_CREAT | O_TRUNC | O_RDWR, 0600);
		CHECK(fd >= 0);
		for (int i = 0; i < 4; i++)
			CHECK(write(fd, block, sizeof(block)) == sizeof(block));
		for (int i = 0; i < 4; i++) {
			CHECK(pread(fd, copy, sizeof(copy), i * sizeof(copy)) == sizeof(copy));
			CHECK(memcmp(block, copy, sizeof(copy)) == 0);
		}
		CHECK(close(fd) == 0);
		CHECK(unlink(name) == 0);
	}
}

static int shared_fd;
static atomic_long added;

/* Each thread has its own mapping of the file, and all add to the same numbers in it. */
static void add_in_file(int index)
{
	long own = 0;
	for (int round = 0; !atomic_load(&stop); round++) {
		off_t offset = (round + index) % 4 * PAGE;
		atomic_long *page = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED,
					 shared_fd, offset);
		if (page == MAP_FAILED) {
			fail("no mapping, errno %d", errno);
			return;
		}
		for (int i = 0; i < 100; i++, own++)
			atomic_fetch_add(&page[0], 1);
		atomic_store(&page[1 + index], own);
		if (round % 8 == index % 8)
			CHECK(msync(page, PAGE, MS_SYNC) == 0);
		CHECK(munmap(page, PAGE) == 0);
		long seen;
		off_t at = offset + (1 + index) * sizeof(seen);
		CHECK(pread(shared_fd, &seen, sizeof(seen), at) == sizeof(seen));
		if (seen != own)
			fail("thread %d read %ld instead of %ld", index, seen, own);
	}
	atomic_fetch_add(&added, own);
}

static void shared_files(void)
{
	shared_fd = open("/tmp-smp-shared", O_CREAT | O_TRUNC | O_RDWR, 0600);
	CHECK(shared_fd >= 0 && ftruncate(shared_fd, 4 * PAGE) == 0);
	atomic_store(&added, 0);
	run_for_a_while(2 * cpus, add_in_file);
	long sum = 0;
	for (int i = 0; i < 4; i++) {
		long value;
		CHECK(pread(shared_fd, &value, sizeof(value), i * PAGE) == sizeof(value));
		sum += value;
	}
	if (sum != atomic_load(&added))
		fail("the file has %ld instead of %ld", sum, atomic_load(&added));
	CHECK(close(shared_fd) == 0);
	CHECK(unlink("/tmp-smp-shared") == 0);
}

static int pipes[2];
static atomic_long sent, received;

static void use_pipe(int index)
{
	long value;
	if (index % 2 == 0) {
		for (value = 1; !atomic_load(&stop); value++) {
			CHECK(write(pipes[1], &value, sizeof(value)) == sizeof(value));
			atomic_fetch_add(&sent, value);
		}
		value = 0;
		CHECK(write(pipes[1], &value, sizeof(value)) == sizeof(value));
	} else {
		for (;;) {
			CHECK(read(pipes[0], &value, sizeof(value)) == sizeof(value));
			if (value == 0)
				return;
			atomic_fetch_add(&received, value);
		}
	}
}

static void files_and_pipes(void)
{
	run_for_a_while(cpus + 1, use_files);
	atomic_store(&sent, 0);
	atomic_store(&received, 0);
	CHECK(pipe(pipes) == 0);
	run_for_a_while(2 * cpus, use_pipe);
	CHECK(atomic_load(&sent) == atomic_load(&received));
	close(pipes[0]);
	close(pipes[1]);
}

/* ---- Arguments that change while the kernel reads them ---- */

static struct iovec *vectors;
static char *window;

static void change_arguments(int index)
{
	static const unsigned long lengths[] = {1, 100, PAGE, 0, ~0UL, 1UL << 62};
	int null = open("/dev/null", O_WRONLY);
	int fds[2];
	CHECK(null >= 0 && pipe2(fds, O_NONBLOCK) == 0);
	char buffer[64];
	for (unsigned long round = 0; !atomic_load(&stop); round++) {
		struct timespec soon = {0, 1000};
		switch (index % 4) {
		case 0:
			vectors[round % 8].iov_len = lengths[round % 6];
			vectors[round % 8].iov_base = window + round % 5 * 1000;
			break;
		case 1:
			/* It may fail, but the kernel must go on. */
			(void)!writev(null, vectors, 8);
			(void)!writev(fds[1], vectors, 8);
			(void)!read(fds[0], window, 2 * PAGE);
			break;
		case 2:
			mprotect(window + PAGE, PAGE, round % 2 ? PROT_NONE : PROT_READ | PROT_WRITE);
			if (round % 8 == 0)
				mmap(window + PAGE, PAGE, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
			break;
		default:
			(void)!write(fds[1], window + PAGE - 20, 40);
			(void)!read(fds[0], window + PAGE - 20, 40);
			(void)!readlink("/proc/self/exe", window + PAGE - 2, 20);
			syscall(SYS_futex, window + PAGE, FUTEX_WAIT_PRIVATE, 0, &soon, NULL, 0);
			(void)!read(fds[0], buffer, sizeof(buffer));
		}
	}
	close(null);
	close(fds[0]);
	close(fds[1]);
}

static void changing_arguments(void)
{
	vectors = map_pages(1);
	window = map_pages(4);
	run_for_a_while(4 > 2 * cpus ? 4 : 2 * cpus, change_arguments);
}

/* ---- Programs in parallel ---- */

static void run_programs(int index)
{
	char code[16];
	snprintf(code, sizeof(code), "%d", index + 1);
	while (!atomic_load(&stop)) {
		pid_t pid = vfork();
		if (pid == 0) {
			execl("/proc/self/exe", "init", "exit", code, NULL);
			_exit(99);
		}
		int status = -1;
		CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != index + 1)
			fail("program %d: status %#x", index, status);
	}
}

static void programs(void)
{
	run_for_a_while(2 * cpus, run_programs);
}

static bool run_case(const char *name, void (*run)(void))
{
	double start = now();
	failure[0] = 0;
	atomic_flag_clear(&has_failure);
	atomic_store(&stop, false);
	run();
	if (failure[0])
		printf("SMP_CASE %s: FAIL (%s)\n", name, failure);
	else
		printf("SMP_CASE %s: PASS (%.1f s)\n", name, now() - start);
	fflush(stdout);
	return !failure[0];
}

int main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "exit") == 0)
		return atoi(argv[2]);
	cpus = argc > 1 ? atoi(argv[1]) : sysconf(_SC_NPROCESSORS_ONLN);
	if (argc > 2)
		seconds = atof(argv[2]);
	if (cpus < 1 || cpus > MAX_THREADS / 4)
		return 2;

	static const struct {
		const char *name;
		void (*run)(void);
	} cases[] = {
		{"threads_run_in_parallel", threads_run_in_parallel},
		{"cpu_numbers", cpu_numbers},
		{"mutexes", mutexes},
		{"address_space", address_space},
		{"faults_on_one_page", faults_on_one_page},
		{"fork_while_others_write", fork_while_others_write},
		{"code_in_writable_memory", code_in_writable_memory},
		{"stopped_processes", stopped_processes},
		{"signals_to_running_threads", signals_to_running_threads},
		{"end_while_threads_run", end_while_threads_run},
		{"short_threads", short_threads},
		{"robust_mutexes", robust_mutexes},
		{"vector_registers", vector_registers},
		{"files_and_pipes", files_and_pipes},
		{"shared_files", shared_files},
		{"changing_arguments", changing_arguments},
		{"programs", programs},
	};
	int count = sizeof(cases) / sizeof(cases[0]), passed = 0;
	for (int i = 0; i < count; i++)
		passed += run_case(cases[i].name, cases[i].run);
	printf("SMP_SUMMARY: %d/%d PASS with %d CPUs\n", passed, count, cpus);
	if (passed == count && getpid() == 1)
		puts("IT02_FIRST_BOOT_MARKER"); /* Ends QEMU. */
	return passed == count ? 42 : 1;
}
