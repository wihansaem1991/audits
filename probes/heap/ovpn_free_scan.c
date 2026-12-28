/*
 * macOS interposer: on every free()/realloc() scan the block for known secret
 * byte strings and report who freed it.  For programs that use libc malloc
 * directly (OpenVPN), where CRYPTO_set_mem_functions() does not apply.
 *
 *   cc -dynamiclib -g probes/ovpn_free_scan.c -o /tmp/free_scan.dylib
 *   FREE_SCAN_SECRETS='name=hex:00112233...,name2=str:password' \
 *   DYLD_INSERT_LIBRARIES=/tmp/free_scan.dylib ./test_auth_token
 *
 * Each hit prints the pattern name, block size and the first frames as
 * image+offset; resolve them with `atos -o <image> -l <load address> <addr>`.
 * Works only for binaries we built ourselves (not SIP-protected).
 */
#include <dlfcn.h>
#include <execinfo.h>
#include <malloc/malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DYLD_INTERPOSE(_replacement, _replacee)                               \
    __attribute__((used)) static struct {                                     \
        const void *replacement;                                              \
        const void *replacee;                                                 \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&_replacement,                         \
          (const void *)(unsigned long)&_replacee };

#define MAXSEC 16
#define WIN 24
#define MAXHITS 64

static struct {
    char name[32];
    unsigned char bytes[WIN];
    size_t len;
} sec[MAXSEC];
static int nsec = -1;
static int busy;
static struct {
    void *caller;
    int sec;
} seen[MAXHITS];
static int nseen;

static int hexval(int c)
{
    return c >= '0' && c <= '9' ? c - '0'
        : c >= 'a' && c <= 'f' ? c - 'a' + 10
        : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* name=hex:..., name=str:...; long values are cut to a middle window */
static void load(void)
{
    const char *s = getenv("FREE_SCAN_SECRETS");
    unsigned char buf[512];

    nsec = 0;
    while (s != NULL && *s != '\0' && nsec < MAXSEC) {
        const char *eq = strchr(s, '='), *end = strchr(s, ',');
        size_t n = 0, nl;

        if (end == NULL)
            end = s + strlen(s);
        if (eq == NULL || eq > end)
            break;
        nl = (size_t)(eq - s) < sizeof(sec[0].name) - 1 ? (size_t)(eq - s) : sizeof(sec[0].name) - 1;
        memcpy(sec[nsec].name, s, nl);
        if (strncmp(eq + 1, "hex:", 4) == 0) {
            const char *h = eq + 5;

            while (h + 1 < end && n < sizeof(buf)) {
                buf[n++] = (unsigned char)(hexval(h[0]) * 16 + hexval(h[1]));
                h += 2;
            }
        } else if (strncmp(eq + 1, "str:", 4) == 0) {
            n = (size_t)(end - (eq + 5));
            if (n > sizeof(buf))
                n = sizeof(buf);
            memcpy(buf, eq + 5, n);
        }
        if (n >= 8) {
            size_t len = n < WIN ? n : WIN;

            memcpy(sec[nsec].bytes, buf + (n - len) / 2, len);
            sec[nsec].len = len;
            nsec++;
        }
        s = *end ? end + 1 : end;
    }
}

static void report(int s, size_t size)
{
    void *frames[6];
    int n = backtrace(frames, 6), i;
    char line[512];
    int len;

    /* frames[0] = report, [1] = scan, [2] = hook, [3] = caller of free */
    if (n < 4)
        return;
    for (i = 0; i < nseen; i++)
        if (seen[i].caller == frames[3] && seen[i].sec == s)
            return;
    if (nseen < MAXHITS) {
        seen[nseen].caller = frames[3];
        seen[nseen].sec = s;
        nseen++;
    }
    len = snprintf(line, sizeof(line), "FREE_SCAN hit %s in %zu-byte block, freed from:", sec[s].name, size);
    for (i = 3; i < n && len < (int)sizeof(line) - 80; i++) {
        Dl_info info;

        if (dladdr(frames[i], &info) && info.dli_fname != NULL) {
            const char *base = strrchr(info.dli_fname, '/');

            len += snprintf(line + len, sizeof(line) - len, " %s+0x%lx(%s)",
                base ? base + 1 : info.dli_fname,
                (unsigned long)((uintptr_t)frames[i] - (uintptr_t)info.dli_fbase),
                info.dli_sname ? info.dli_sname : "?");
        }
    }
    line[len < (int)sizeof(line) - 1 ? len : (int)sizeof(line) - 2] = '\n';
    write(2, line, (size_t)(len < (int)sizeof(line) - 1 ? len + 1 : (int)sizeof(line) - 1));
}

static void scan(void *p)
{
    size_t size;
    int s;

    if (busy || p == NULL)
        return;
    busy = 1;
    if (nsec < 0)
        load();
    size = malloc_size(p);
    for (s = 0; s < nsec; s++)
        if (size >= sec[s].len && memmem(p, size, sec[s].bytes, sec[s].len) != NULL) {
            report(s, size);
            break;
        }
    busy = 0;
}

static void hook_free(void *p)
{
    scan(p);
    free(p);
}

/* a moving realloc frees the old block; copy by hand so we see it intact */
static void *hook_realloc(void *p, size_t n)
{
    void *q;
    size_t old;

    if (p == NULL || n == 0)
        return realloc(p, n);
    old = malloc_size(p);
    if (n <= old)
        return realloc(p, n);
    if ((q = malloc(n)) == NULL)
        return NULL;
    memcpy(q, p, old);
    scan(p);
    free(p);
    return q;
}

DYLD_INTERPOSE(hook_free, free)
DYLD_INTERPOSE(hook_realloc, realloc)
