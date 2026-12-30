// Linux/glibc, one native library per process. Same dynamically resolved ABI.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <time.h>

#ifdef COUNT_ALLOC
// A separate diagnostic build counts interposed libc calls, excluding setup.
extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
static uint64_t calls;
void *malloc(size_t n) { ++calls; return __libc_malloc(n); }
void *calloc(size_t m, size_t n) { ++calls; return __libc_calloc(m, n); }
void *realloc(void *p, size_t n) { ++calls; return __libc_realloc(p, n); }
#endif

typedef uint64_t (*kernel_fn)(uint64_t, const uint8_t *, size_t);
struct record { uint32_t size, expected; uint8_t data[8193]; };
static struct record corpus[512];
static uint64_t ns(clockid_t id) {
    struct timespec ts;
    if (clock_gettime(id, &ts)) abort();
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "%s\n", dlerror()); return 2; }
    kernel_fn kernel = (kernel_fn)dlsym(lib, "kernel");
    int (*enter)(void) = dlsym(lib,"blood_thread_enter");
    void (*leave)(void) = dlsym(lib,"blood_thread_leave");
    int (*trap)(void) = dlsym(lib,"blood_last_trap_code");
    if (!kernel) return 2;
    if (enter) enter();
    int kind = atoi(argv[2]), samples = atoi(argv[3]), batch = atoi(argv[4]);
    if (kind < 0 || kind > 4 || samples < 1 || samples > 1000000 || batch < 1 || batch > 10000) return 2;
    int n=0;
    while (n < 512 && fread(&corpus[n].size,4,1,stdin)) {
        struct record *r=&corpus[n];
        if (r->size > sizeof(r->data) || fread(&r->expected,4,1,stdin)!=1 ||
            fread(r->data,1,r->size,stdin)!=r->size) return 2;
        if (kernel(kind,r->data,r->size)!=r->expected || (trap && trap())) {
            fprintf(stderr,"failed kind %d record %d\n",kind,n);
            return 1;
        }
        ++n;
    }
    if (!n || !feof(stdin)) return 2;
    uint64_t *times = calloc(samples, sizeof(uint64_t));
    if (!times) return 2;
    unsigned pos=0;
    for (int i=0; i<10000; ++i) {
        struct record *r=&corpus[i%n];
        if (kernel(kind,r->data,r->size)!=r->expected) return 1;
    }
    uint64_t cpu=ns(CLOCK_PROCESS_CPUTIME_ID);
#ifdef COUNT_ALLOC
    calls=0;
#endif
    for (int i=0; i<samples; ++i) {
        uint64_t start=ns(CLOCK_MONOTONIC);
        for (int j=0; j<batch; ++j) {
            const struct record *r=&corpus[pos];
            // Zero is reserved for a Blood trap. Compare every result.
            if (kernel(kind,r->data,r->size)!=r->expected) return 1;
            if (++pos==(unsigned)n) pos=0;
        }
        times[i]=ns(CLOCK_MONOTONIC)-start;
    }
    cpu=ns(CLOCK_PROCESS_CPUTIME_ID)-cpu;

#ifdef COUNT_ALLOC
    printf("%lu\n",calls);
#else
    FILE *status=fopen("/proc/self/status","r");
    char line[256];
    unsigned long peak=0;
    if (!status) return 2;
    while (fgets(line,sizeof(line),status))
        if (sscanf(line,"VmHWM: %lu",&peak)==1) break;
    fclose(status);
    if (!peak) return 2;
    printf("%lu %lu\n",peak,cpu);
    for (int i=0;i<samples;++i) printf("%lu\n",times[i]);
#endif
    free(times);
    if (leave) leave();
    return 0;
}
