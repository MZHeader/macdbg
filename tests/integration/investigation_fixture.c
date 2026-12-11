#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static void *worker(void *arg) {
    (void)arg;
    sleep(30);
    return NULL;
}

__attribute__((noinline)) void investigation_ready(char *text) {
    puts(text);
}

int main(void) {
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
