/*
 * stackprobe.h -- measurement-only helper, NOT for upstream.
 *
 * Idea: run the function under test deep in the stack (below a 32 KiB gap),
 * return, and then scan the stack area that the function and everything it
 * called used, looking for leftover copies of known secret bytes.
 *
 *   sp_measure()          <- reference frame
 *     sp_wipe()           zero the whole area we are going to scan
 *     sp_call()           32 KiB gap, then fn(arg)  -> frames of the target
 *     post()              register secrets only known after the call
 *     sp_scan()           small frame, lies inside the gap, reads below it
 *
 * A secret byte counts as "left on the stack" when it is part of a run of at
 * least SP_WIN consecutive secret bytes found in the scanned area.
 *
 * Secrets are kept in static storage (sp_secrets[]) or referenced on the heap,
 * never on the stack, so the scanner cannot find its own reference copy.
 */
#ifndef STACKPROBE_H
#define STACKPROBE_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#if defined(__clang__)
#define SP_NOINLINE __attribute__((noinline))
#else
#define SP_NOINLINE __attribute__((noipa))
#endif

#define SP_GAP         (32 * 1024)
#define SP_SCAN        (192 * 1024)
#define SP_WIN         8
#define SP_MAX_SECRET  512
#define SP_MAX_SECRETS 40

struct sp_secret
{
    char name[64];
    uint8_t copy[SP_MAX_SECRET];
    const uint8_t *ref; /* heap reference, read at scan time */
    size_t len;
};

struct sp_hit
{
    size_t covered;
    size_t depth;      /* bytes below the gap of the shallowest hit */
    size_t first_k;    /* secret offset of the first window found */
    uint8_t dump[64];  /* stack bytes around the first window found */
    size_t dump_depth; /* depth of dump[0] */
};

typedef void (*sp_fn)(void *arg);

static struct sp_secret sp_secrets[SP_MAX_SECRETS];
static size_t sp_nsecrets;
static struct sp_hit sp_hits[SP_MAX_SECRETS];
static uintptr_t sp_top;
static const char *sp_tag = "unknown";
static FILE *sp_out;
static size_t sp_total_measures;
static size_t sp_total_leaky;

static void
sp_add_copy(const char *name, const void *p, size_t len)
{
    if (sp_nsecrets >= SP_MAX_SECRETS || len > SP_MAX_SECRET)
    {
        fprintf(stderr, "stackprobe: secret table full / too long (%s)\n", name);
        exit(3);
    }
    struct sp_secret *s = &sp_secrets[sp_nsecrets++];
    snprintf(s->name, sizeof(s->name), "%s", name);
    memcpy(s->copy, p, len);
    s->ref = NULL;
    s->len = len;
}

static void
sp_add_ref(const char *name, const void *p, size_t len)
{
    if (sp_nsecrets >= SP_MAX_SECRETS || len > SP_MAX_SECRET)
    {
        fprintf(stderr, "stackprobe: secret table full / too long (%s)\n", name);
        exit(3);
    }
    struct sp_secret *s = &sp_secrets[sp_nsecrets++];
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->ref = (const uint8_t *)p;
    s->len = len;
}

SP_NOINLINE static void
sp_wipe(void)
{
    uint8_t area[SP_GAP + SP_SCAN + 4096];
    memset(area, 0, sizeof(area));
    __asm__ volatile("" : : "r"(area) : "memory");
}

/*
 * Zero the SIMD registers so that secret bytes the harness itself moved
 * (memcpy into the secret table uses q registers) cannot be spilled to the
 * stack by the measured call (e.g. by the lazy-binding PLT trampoline,
 * which saves q0-q7).
 */
SP_NOINLINE static void
sp_clear_vregs(void)
{
#if defined(__aarch64__)
    __asm__ volatile("movi v0.16b, #0\n\tmovi v1.16b, #0\n\tmovi v2.16b, #0\n\tmovi v3.16b, #0\n\t"
                     "movi v4.16b, #0\n\tmovi v5.16b, #0\n\tmovi v6.16b, #0\n\tmovi v7.16b, #0\n\t"
                     "movi v16.16b, #0\n\tmovi v17.16b, #0\n\tmovi v18.16b, #0\n\tmovi v19.16b, #0\n\t"
                     "movi v20.16b, #0\n\tmovi v21.16b, #0\n\tmovi v22.16b, #0\n\tmovi v23.16b, #0\n\t"
                     "movi v24.16b, #0\n\tmovi v25.16b, #0\n\tmovi v26.16b, #0\n\tmovi v27.16b, #0\n\t"
                     "movi v28.16b, #0\n\tmovi v29.16b, #0\n\tmovi v30.16b, #0\n\tmovi v31.16b, #0\n\t"
                     :
                     :
                     : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18", "v19",
                       "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30",
                       "v31");
#endif
}

SP_NOINLINE static void
sp_call(sp_fn fn, void *arg)
{
    uint8_t gap[SP_GAP];
    __asm__ volatile("" : : "r"(gap) : "memory");
    sp_top = (uintptr_t)gap;
    fn(arg);
    __asm__ volatile("" : : "r"(gap) : "memory");
}

/* small frame: lives in the top of the (now unused) gap */
SP_NOINLINE static void
sp_scan(void)
{
    const uint8_t *lo = (const uint8_t *)(sp_top - SP_SCAN);
    const size_t n = SP_SCAN;
    uint8_t cov[SP_MAX_SECRET];

    for (size_t s = 0; s < sp_nsecrets; s++)
    {
        const uint8_t *sec = sp_secrets[s].ref ? sp_secrets[s].ref : sp_secrets[s].copy;
        const size_t len = sp_secrets[s].len;
        size_t depth = 0;
        bool dumped = false;

        memset(cov, 0, sizeof(cov));
        for (size_t k = 0; k + SP_WIN <= len; k++)
        {
            const uint8_t *w = sec + k;
            for (size_t i = 0; i + SP_WIN <= n; i++)
            {
                if (lo[i] == w[0] && memcmp(lo + i, w, SP_WIN) == 0)
                {
                    memset(cov + k, 1, SP_WIN);
                    size_t d = sp_top - (uintptr_t)(lo + i);
                    if (!dumped)
                    {
                        size_t st = i >= 16 ? i - 16 : 0;
                        if (st + 64 > n)
                        {
                            st = n - 64;
                        }
                        memcpy(sp_hits[s].dump, lo + st, 64);
                        sp_hits[s].dump_depth = sp_top - (uintptr_t)(lo + st);
                        sp_hits[s].first_k = k;
                        dumped = true;
                    }
                    if (depth == 0 || d < depth)
                    {
                        depth = d;
                    }
                    break;
                }
            }
        }
        size_t c = 0;
        for (size_t k = 0; k < len; k++)
        {
            c += cov[k];
        }
        sp_hits[s].covered = c;
        sp_hits[s].depth = depth;
    }
}

static void
sp_report(const char *measure)
{
    size_t sum = 0;
    for (size_t s = 0; s < sp_nsecrets; s++)
    {
        sum += sp_hits[s].covered;
        printf("[probe] %-6s %-44s %-34s len=%3zu residue=%3zu depth=%zu\n", sp_tag, measure,
               sp_secrets[s].name, sp_secrets[s].len, sp_hits[s].covered, sp_hits[s].depth);
        if (getenv("SP_DEBUG") && sp_hits[s].covered)
        {
            const uint8_t *sec = sp_secrets[s].ref ? sp_secrets[s].ref : sp_secrets[s].copy;
            printf("          first window at secret+%zu; secret:", sp_hits[s].first_k);
            for (size_t i = 0; i < sp_secrets[s].len && i < 64; i++)
            {
                printf("%s%02x", (i % 16) ? "" : " ", sec[i]);
            }
            printf("\n          stack from depth %zu:", sp_hits[s].dump_depth);
            for (size_t i = 0; i < 64; i++)
            {
                printf("%s%02x", (i % 16) ? "" : " ", sp_hits[s].dump[i]);
            }
            printf("\n");
        }
        if (sp_out)
        {
            fprintf(sp_out, "%s\t%s\t%s\t%zu\t%zu\t%zu\n", sp_tag, measure, sp_secrets[s].name,
                    sp_secrets[s].len, sp_hits[s].covered, sp_hits[s].depth);
        }
    }
    printf("[probe] %-6s %-44s => %s (%zu bytes)\n", sp_tag, measure, sum ? "LEFT" : "clean", sum);
    if (sp_out)
    {
        fprintf(sp_out, "%s\t%s\t%s\t%zu\t%zu\t%zu\n", sp_tag, measure, "TOTAL", (size_t)0, sum,
                (size_t)0);
        fflush(sp_out);
    }
    sp_total_measures++;
    if (sum)
    {
        sp_total_leaky++;
    }
}

/*
 * Run fn(arg) deep in the stack and report which registered secrets were
 * left behind.  post() (may be NULL) runs after the call and before the
 * scan to register secrets that only exist after the call.  The secret
 * table is reset afterwards.
 */
SP_NOINLINE static size_t
sp_measure(const char *measure, sp_fn fn, void *arg, sp_fn post)
{
    sp_wipe();
    sp_clear_vregs();
    sp_call(fn, arg);
    if (post)
    {
        post(arg);
    }
    sp_scan();
    sp_report(measure);
    size_t sum = 0;
    for (size_t s = 0; s < sp_nsecrets; s++)
    {
        sum += sp_hits[s].covered;
    }
    sp_nsecrets = 0;
    return sum;
}

static void
sp_init(int argc, char **argv)
{
    if (argc > 1)
    {
        sp_tag = argv[1];
    }
    const char *out = getenv("SP_OUT");
    if (out)
    {
        sp_out = fopen(out, "a");
    }
}

static void
sp_fill_random(uint8_t *p, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(p, 1, len, f) != len)
    {
        fprintf(stderr, "stackprobe: /dev/urandom failed\n");
        exit(3);
    }
    fclose(f);
}

/* ---------------- SELFTEST ---------------- */

static uint8_t *sp_self_secret; /* heap, 48 bytes */

SP_NOINLINE static void
sp_fake_leak(void *arg)
{
    uint8_t tmp[48];
    memcpy(tmp, arg, sizeof(tmp));
    __asm__ volatile("" : : "r"(tmp) : "memory");
}

SP_NOINLINE static void
sp_fake_memzero(void *arg)
{
    uint8_t tmp[48];
    memcpy(tmp, arg, sizeof(tmp));
    __asm__ volatile("" : : "r"(tmp) : "memory");
    secure_memzero(tmp, sizeof(tmp));
}

/* plain memset at the end: a dead store the compiler may drop at -O2 */
SP_NOINLINE static void
sp_fake_plain_memset(void *arg)
{
    uint8_t tmp[48];
    memcpy(tmp, arg, sizeof(tmp));
    __asm__ volatile("" : : "r"(tmp) : "memory");
    memset(tmp, 0, sizeof(tmp));
}

SP_NOINLINE static void
sp_fake_deep_leak(void *arg)
{
    uint8_t pad[120 * 1024];
    __asm__ volatile("" : : "r"(pad) : "memory");
    sp_fake_leak(arg);
    __asm__ volatile("" : : "r"(pad) : "memory");
}

static void
sp_self_post(void *arg)
{
    sp_add_ref("selftest-secret", arg, 48);
}

static void
sp_selftest(void)
{
    sp_self_secret = malloc(48);
    sp_fill_random(sp_self_secret, 48);

    size_t leak = sp_measure("SELFTEST fake_leak (expect 48)", sp_fake_leak, sp_self_secret,
                             sp_self_post);
    size_t deep = sp_measure("SELFTEST fake_deep_leak 120KiB (expect 48)", sp_fake_deep_leak,
                             sp_self_secret, sp_self_post);
    size_t zero = sp_measure("SELFTEST fake_secure_memzero (expect 0)", sp_fake_memzero,
                             sp_self_secret, sp_self_post);
    size_t plain = sp_measure("SELFTEST fake_plain_memset (info)", sp_fake_plain_memset,
                              sp_self_secret, sp_self_post);

    printf("[probe] %-6s SELFTEST %s (leak=%zu deep=%zu secure_memzero=%zu plain_memset=%zu)\n",
           sp_tag, (leak == 48 && deep == 48 && zero == 0) ? "PASS" : "FAIL", leak, deep, zero,
           plain);
    if (!(leak == 48 && deep == 48 && zero == 0))
    {
        exit(2);
    }
    sp_total_measures = 0;
    sp_total_leaky = 0;
    free(sp_self_secret);
}

#endif /* STACKPROBE_H */
