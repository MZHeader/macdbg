#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

__attribute__((used, section("__TEXT,__ustring")))
static const uint16_t wide_marker[] = u"Wide-東京 😀";
__attribute__((used)) static const char *const utf8_marker = "UTF-8 München ✓";

static void *worker(void *arg) {
    (void)arg;
    sleep(30);
    return NULL;
}

__attribute__((noinline)) void investigation_ready(char *text) {
    puts(text);
}

__attribute__((noinline)) void boundary_ready(const char *end, const char *next) {
    (void)end; (void)next;
}

static int boundary(void) {
    size_t page = (size_t)getpagesize();
    char *base = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (base == MAP_FAILED) return 2;
    const char marker[] = "LAST12_BYTES";
    char *tail = base + page - sizeof(marker);
    memcpy(tail, marker, sizeof(marker));
    strcpy(base + 2 * page, "RESUMED_REGION");
    if (munmap(base + page, page)) return 3;
    boundary_ready(tail, base + 2 * page);
    munmap(base, page);
    munmap(base + 2 * page, page);
    return 0;
}

enum { WRITERS = 4, CALLS = 8 };
static _Atomic int ready;
static int sink;
static char trace_values[WRITERS][CALLS];

static void *write_markers(void *context) {
    char *values = trace_values[(uintptr_t)context];
    atomic_fetch_add(&ready, 1);
    while (atomic_load(&ready) < WRITERS) sched_yield();
    for (int i = 0; i < CALLS; i++) {
        // Identical bytes, distinct addresses. Each call must appear once.
        values[i] = 'x';
        if (write(sink, &values[i], 1) != 1) return (void *)1;
    }
    return NULL;
}

static int parallel_writes(void) {
    pthread_t threads[WRITERS];
    sink = open("/dev/null", O_WRONLY);
    if (sink < 0) return 2;
    for (uintptr_t i = 0; i < WRITERS; i++)
        if (pthread_create(&threads[i], NULL, write_markers, (void *)i)) return 3;
    for (int i = 0; i < WRITERS; i++) {
        void *error;
        if (pthread_join(threads[i], &error) || error) return 4;
    }
    return close(sink) != 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "boundary")) return boundary();
    if (argc == 2 && !strcmp(argv[1], "parallel")) return parallel_writes();
    char *text = mmap((void *)0x400000000ULL, 16384, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (text == MAP_FAILED) return 2;
    pthread_t tid;
    if (pthread_create(&tid, NULL, worker, NULL)) return 3;
    snprintf(text, 128, "ReviewHeap-%06d", 992);
    char cwd[4096];
    printf("marker=%d explicit=%d cwd=%s\n", getenv("REVIEW_DUMMY") != NULL,
           getenv("EXPLICIT_TEST") != NULL, getcwd(cwd, sizeof(cwd)));
    investigation_ready(text);
    munmap(text, 16384);
    return 0;
}
