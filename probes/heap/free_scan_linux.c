/* LD_PRELOAD: on free()/realloc() scan the block for FREE_SCAN_HEX and print
 * who freed it (frames as file+offset for addr2line). Linux/glibc only. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void (*real_free)(void *);
static void *(*real_realloc)(void *, size_t);
static unsigned char pat[64];
static size_t patlen;
static int busy, hits;
static void init(void)
{
    if (!real_free) {
        real_free = dlsym(RTLD_NEXT, "free");
        real_realloc = dlsym(RTLD_NEXT, "realloc");
        const char *h = getenv("FREE_SCAN_HEX");
        for (patlen = 0; h && h[2 * patlen] && h[2 * patlen + 1] && patlen < sizeof(pat); patlen++)
            sscanf(h + 2 * patlen, "%2hhx", &pat[patlen]);
    }
}
static void scan(void *p)
{
    if (!p || !patlen || busy)
        return;
    busy = 1;
    size_t n = malloc_usable_size(p);
    unsigned char *b = p;
    for (size_t i = 0; i + patlen <= n; i++) {
        if (memcmp(b + i, pat, patlen) == 0) {
            void *fr[6];
            int k = backtrace(fr, 6);
            hits++;
            fprintf(stderr, "FREE_SCAN hit block=%zu at=%zu", n, i);
            for (int j = 1; j < k; j++) {
                Dl_info d;
                if (dladdr(fr[j], &d) && d.dli_fname)
                    fprintf(stderr, " %s+0x%lx", strrchr(d.dli_fname, '/') ? strrchr(d.dli_fname, '/') + 1 : d.dli_fname,
                            (unsigned long)((char *)fr[j] - (char *)d.dli_fbase) - 1);
            }
            fprintf(stderr, "\n");
            break;
        }
    }
    busy = 0;
}
void free(void *p) { init(); scan(p); real_free(p); }
void *realloc(void *p, size_t s) { init(); scan(p); return real_realloc(p, s); }
__attribute__((destructor)) static void done(void) { fprintf(stderr, "FREE_SCAN total hits=%d\n", hits); }
