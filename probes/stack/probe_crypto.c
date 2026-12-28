/*
 * probe_crypto.c -- measurement only, NOT for upstream.
 * Stack residue of secrets in crypto_epoch.c, crypto.c, crypto_openssl.c.
 * Linked like crypto_testdriver plus -Wl,--wrap=rand_bytes.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "syshead.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <setjmp.h>
#include <unistd.h>
#include <cmocka.h>

#include "crypto.h"
#include "crypto_epoch.h"
#include "buffer.h"
#include "test_common.h"

/* include the source so the static epoch_key_iterate() can be measured alone */
#include "crypto_epoch.c"

#include "stackprobe.h"

#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"

/* ---- RNG log (rand_bytes is wrapped) ---- */
int __real_rand_bytes(uint8_t *output, int len);
int __wrap_rand_bytes(uint8_t *output, int len);

#define RLOG_MAX 16
static struct
{
    uint8_t data[256];
    size_t len;
} rlog[RLOG_MAX];
static size_t rlog_n;
static bool rlog_on;

int
__wrap_rand_bytes(uint8_t *output, int len)
{
    int ret = __real_rand_bytes(output, len);
    if (rlog_on && rlog_n < RLOG_MAX && len > 0 && len <= 256)
    {
        memcpy(rlog[rlog_n].data, output, (size_t)len);
        rlog[rlog_n].len = (size_t)len;
        rlog_n++;
    }
    return ret;
}

static void
rlog_register(const char *prefix)
{
    for (size_t i = 0; i < rlog_n; i++)
    {
        char name[64];
        snprintf(name, sizeof(name), "%s rand#%zu", prefix, i);
        sp_add_copy(name, rlog[i].data, rlog[i].len);
    }
    rlog_n = 0;
    rlog_on = false;
}

/* ---- helpers (phase 1: compute expected secrets on the heap) ---- */

/* full first HKDF block T(1) of OVPN-Expand-Label(secret, label, "", declared_len) */
static void
full_block(const uint8_t *secret, const char *label, uint16_t declared_len, uint8_t *out32)
{
    uint8_t info[64];
    size_t n = 0;
    size_t ll = strlen(label);
    info[n++] = (uint8_t)(declared_len >> 8);
    info[n++] = (uint8_t)(declared_len & 0xff);
    info[n++] = (uint8_t)(5 + ll);
    memcpy(info + n, "ovpn ", 5);
    n += 5;
    memcpy(info + n, label, ll);
    n += ll;
    info[n++] = 0;
    ovpn_hkdf_expand(secret, info, n, out32, 32);
}

static void
next_epoch_key(const uint8_t *e, uint8_t *out32)
{
    const uint8_t lbl[] = "datakey upd";
    ovpn_expand_label(e, 32, lbl, sizeof(lbl) - 1, NULL, 0, out32, 32);
}

/* register E, K(E) and IV block(E) for AES-256-GCM */
static void
add_epoch_secrets(const char *tag, const uint8_t *e, bool with_e)
{
    uint8_t *k = malloc(32), *iv = malloc(32);
    char name[64];
    full_block(e, "data_key", 32, k);
    full_block(e, "data_iv", 12, iv);
    if (with_e)
    {
        snprintf(name, sizeof(name), "%s epoch key", tag);
        sp_add_copy(name, e, 32);
    }
    snprintf(name, sizeof(name), "%s data key", tag);
    sp_add_copy(name, k, 32);
    snprintf(name, sizeof(name), "%s data_iv T(1)", tag);
    sp_add_copy(name, iv, 32);
    free(k);
    free(iv);
}

/* ---- M1-M3 ovpn_hkdf_expand ---- */
struct hkdf_arg
{
    uint8_t *secret, *info, *out;
    size_t info_len, out_len;
};

static void
t_hkdf(void *a)
{
    struct hkdf_arg *h = a;
    ovpn_hkdf_expand(h->secret, h->info, h->info_len, h->out, h->out_len);
}

static void
p_hkdf(void *a)
{
    struct hkdf_arg *h = a;
    sp_add_ref("output (OKM)", h->out, h->out_len);
}

static void
m_hkdf(size_t out_len)
{
    struct hkdf_arg *h = calloc(1, sizeof(*h));
    h->secret = malloc(32);
    h->info = malloc(16);
    h->out = calloc(1, 64);
    sp_fill_random(h->secret, 32);
    memcpy(h->info, "probe-info-label", 16);
    h->info_len = 16;
    h->out_len = out_len;
    sp_add_ref("PRK input", h->secret, 32);
    char name[64];
    snprintf(name, sizeof(name), "ovpn_hkdf_expand out_len=%zu", out_len);
    sp_measure(name, t_hkdf, h, p_hkdf);
    free(h->secret);
    free(h->info);
    free(h->out);
    free(h);
}

/* ---- M4 ovpn_expand_label ---- */
static void
t_label(void *a)
{
    struct hkdf_arg *h = a;
    ovpn_expand_label(h->secret, 32, (const uint8_t *)"probe", 5, NULL, 0, h->out, h->out_len);
}

static void
m_label(void)
{
    struct hkdf_arg *h = calloc(1, sizeof(*h));
    h->secret = malloc(32);
    h->out = calloc(1, 64);
    h->out_len = 32;
    sp_fill_random(h->secret, 32);
    sp_add_ref("secret input", h->secret, 32);
    sp_measure("ovpn_expand_label out_len=32", t_label, h, p_hkdf);
    free(h->secret);
    free(h->out);
    free(h);
}

/* ---- M5 epoch_data_key_derive ---- */
struct derive_arg
{
    struct key_parameters *kp;
    struct epoch_key *ek;
    struct key_type kt;
};

static void
t_derive(void *a)
{
    struct derive_arg *d = a;
    epoch_data_key_derive(d->kp, d->ek, &d->kt);
}

static void
m_derive(void)
{
    struct derive_arg *d = calloc(1, sizeof(*d));
    d->kp = calloc(1, sizeof(*d->kp));
    d->ek = calloc(1, sizeof(*d->ek));
    init_key_type(&d->kt, "AES-256-GCM", "none", false);
    sp_fill_random(d->ek->epoch_key, 32);
    d->ek->epoch = 5;
    add_epoch_secrets("E5", d->ek->epoch_key, true);
    sp_measure("epoch_data_key_derive AES-256-GCM", t_derive, d, NULL);
    secure_memzero(d->kp, sizeof(*d->kp));
    free(d->kp);
    free(d->ek);
    free(d);
}

/* ---- M6-M8 epoch key schedule on a crypto_options ---- */
struct epoch_arg
{
    struct crypto_options *co;
    struct key_type kt;
    struct epoch_key *e1s, *e1r;
    uint16_t new_epoch;
};

static struct epoch_arg *
epoch_arg_new(bool init)
{
    struct epoch_arg *e = calloc(1, sizeof(*e));
    e->co = calloc(1, sizeof(*e->co));
    e->e1s = calloc(1, sizeof(*e->e1s));
    e->e1r = calloc(1, sizeof(*e->e1r));
    init_key_type(&e->kt, "AES-256-GCM", "none", false);
    sp_fill_random(e->e1s->epoch_key, 32);
    sp_fill_random(e->e1r->epoch_key, 32);
    e->e1s->epoch = 1;
    e->e1r->epoch = 1;
    if (init)
    {
        epoch_init_key_ctx(e->co, &e->kt, e->e1s, e->e1r, 4);
    }
    return e;
}

static void
epoch_arg_free(struct epoch_arg *e)
{
    free_epoch_key_ctx(e->co);
    free_key_ctx_bi(&e->co->key_ctx_bi);
    free(e->co);
    free(e->e1s);
    free(e->e1r);
    free(e);
}

static void
t_init(void *a)
{
    struct epoch_arg *e = a;
    epoch_init_key_ctx(e->co, &e->kt, e->e1s, e->e1r, 4);
}

static void
t_iterate_send(void *a)
{
    struct epoch_arg *e = a;
    epoch_iterate_send_key(e->co);
}

static void
t_replace_recv(void *a)
{
    struct epoch_arg *e = a;
    epoch_replace_update_recv_key(e->co, e->new_epoch);
}

static void
m_epoch_init(void)
{
    struct epoch_arg *e = epoch_arg_new(false);
    uint8_t *cur = malloc(32), *nxt = malloc(32);
    add_epoch_secrets("E1send", e->e1s->epoch_key, true);
    add_epoch_secrets("E1recv", e->e1r->epoch_key, true);
    memcpy(cur, e->e1r->epoch_key, 32);
    for (int i = 2; i <= 5; i++)
    {
        char tag[16];
        next_epoch_key(cur, nxt);
        snprintf(tag, sizeof(tag), "E%drecv", i);
        add_epoch_secrets(tag, nxt, true);
        memcpy(cur, nxt, 32);
    }
    sp_measure("epoch_init_key_ctx (future=4)", t_init, e, NULL);
    free(cur);
    free(nxt);
    epoch_arg_free(e);
}

static void
m_epoch_iterate_send(void)
{
    struct epoch_arg *e = epoch_arg_new(true);
    uint8_t *e2 = malloc(32);
    next_epoch_key(e->co->epoch_key_send.epoch_key, e2);
    sp_add_copy("E1send epoch key (old)", e->co->epoch_key_send.epoch_key, 32);
    add_epoch_secrets("E2send", e2, true);
    sp_measure("epoch_iterate_send_key", t_iterate_send, e, NULL);
    free(e2);
    epoch_arg_free(e);
}

static void
t_key_iterate(void *a)
{
    struct epoch_arg *e = a;
    epoch_key_iterate(e->e1s);
}

static void
m_key_iterate(void)
{
    struct epoch_arg *e = epoch_arg_new(false);
    uint8_t *e2 = malloc(32);
    next_epoch_key(e->e1s->epoch_key, e2);
    sp_add_copy("E1 epoch key (input)", e->e1s->epoch_key, 32);
    sp_add_copy("E2 epoch key (new)", e2, 32);
    sp_measure("epoch_key_iterate (static, alone)", t_key_iterate, e, NULL);
    free(e2);
    free(e->co);
    free(e->e1s);
    free(e->e1r);
    free(e);
}

static void
m_epoch_replace_recv(void)
{
    struct epoch_arg *e = epoch_arg_new(true);
    uint8_t *s = malloc(32), *r = malloc(32), *t = malloc(32);
    /* send key 1 -> 3 */
    sp_add_copy("E1send epoch key (old)", e->co->epoch_key_send.epoch_key, 32);
    next_epoch_key(e->co->epoch_key_send.epoch_key, s);
    sp_add_copy("E2send epoch key", s, 32);
    next_epoch_key(s, t);
    add_epoch_secrets("E3send", t, true);
    /* recv key 5 -> 7 */
    memcpy(r, e->co->epoch_key_recv.epoch_key, 32);
    next_epoch_key(r, t);
    add_epoch_secrets("E6recv", t, true);
    memcpy(r, t, 32);
    next_epoch_key(r, t);
    add_epoch_secrets("E7recv", t, true);
    e->new_epoch = 3;
    sp_measure("epoch_replace_update_recv_key (->3)", t_replace_recv, e, NULL);
    free(s);
    free(r);
    free(t);
    epoch_arg_free(e);
}

/* ---- M9-M10 init_key_ctx_bi / init_key_ctx ---- */
struct kctx_arg
{
    struct key_ctx_bi *ctx;
    struct key2 *key2;
    struct key_parameters *kp;
    struct key_type kt;
    char *inline_key;
};

static struct kctx_arg *
kctx_arg_new(void)
{
    struct kctx_arg *k = calloc(1, sizeof(*k));
    k->ctx = calloc(1, sizeof(*k->ctx));
    k->key2 = calloc(1, sizeof(*k->key2));
    k->kp = calloc(1, sizeof(*k->kp));
    init_key_type(&k->kt, "AES-256-CBC", "SHA256", false);
    k->key2->n = 2;
    sp_fill_random((uint8_t *)k->key2->keys, sizeof(k->key2->keys));
    return k;
}

static void
kctx_arg_free(struct kctx_arg *k)
{
    free_key_ctx_bi(k->ctx);
    free(k->ctx);
    free(k->key2);
    free(k->kp);
    free(k->inline_key);
    free(k);
}

static void
add_key2_secrets(const struct key2 *k2)
{
    sp_add_copy("keys[0].cipher", k2->keys[0].cipher, 64);
    sp_add_copy("keys[0].hmac", k2->keys[0].hmac, 64);
    sp_add_copy("keys[1].cipher", k2->keys[1].cipher, 64);
    sp_add_copy("keys[1].hmac", k2->keys[1].hmac, 64);
}

static void
t_init_bi(void *a)
{
    struct kctx_arg *k = a;
    init_key_ctx_bi(k->ctx, k->key2, KEY_DIRECTION_NORMAL, &k->kt, "probe");
}

static void
t_init_ctx(void *a)
{
    struct kctx_arg *k = a;
    init_key_ctx(&k->ctx->encrypt, k->kp, &k->kt, OPENVPN_OP_ENCRYPT, "probe");
}

static void
m_init_bi(void)
{
    struct kctx_arg *k = kctx_arg_new();
    add_key2_secrets(k->key2);
    sp_measure("init_key_ctx_bi AES-256-CBC/SHA256", t_init_bi, k, NULL);
    kctx_arg_free(k);
}

static void
m_init_ctx(void)
{
    struct kctx_arg *k = kctx_arg_new();
    key_parameters_from_key(k->kp, &k->key2->keys[0]);
    sp_add_copy("key_parameters.cipher", k->kp->cipher, 64);
    sp_add_copy("key_parameters.hmac", k->kp->hmac, 64);
    sp_measure("init_key_ctx AES-256-CBC/SHA256", t_init_ctx, k, NULL);
    kctx_arg_free(k);
}

/* ---- M11-M12 static key file parsing ---- */
static char *
static_key_text(const struct key2 *k2)
{
    struct gc_arena gc = gc_new();
    const char *hex =
        format_hex_ex((const uint8_t *)k2->keys, sizeof(k2->keys), 0, 16, "\n", &gc);
    size_t len = strlen(hex) + 200;
    char *s = malloc(len);
    snprintf(s, len, "-----BEGIN OpenVPN Static key V1-----\n%s\n-----END OpenVPN Static key V1-----\n",
             hex);
    secure_memzero((void *)hex, strlen(hex));
    gc_free(&gc);
    return s;
}

static void
t_read_openvpn_key(void *a)
{
    struct kctx_arg *k = a;
    crypto_read_openvpn_key(&k->kt, k->ctx, k->inline_key, true, KEY_DIRECTION_NORMAL, "probe",
                            "probe-key", NULL);
}

static void
t_read_key_file(void *a)
{
    struct kctx_arg *k = a;
    struct key2 *out = calloc(1, sizeof(*out));
    read_key_file(out, k->inline_key, RKF_INLINE | RKF_MUST_SUCCEED);
    secure_memzero(out, sizeof(*out));
    free(out);
}

static void
m_read_openvpn_key(void)
{
    struct kctx_arg *k = kctx_arg_new();
    k->inline_key = static_key_text(k->key2);
    add_key2_secrets(k->key2);
    sp_measure("crypto_read_openvpn_key (inline)", t_read_openvpn_key, k, NULL);
    kctx_arg_free(k);
}

static void
m_read_key_file(void)
{
    struct kctx_arg *k = kctx_arg_new();
    k->inline_key = static_key_text(k->key2);
    add_key2_secrets(k->key2);
    sp_measure("read_key_file (inline)", t_read_key_file, k, NULL);
    kctx_arg_free(k);
}

/* ---- M13 generate_test_crypto_random_key ---- */
static void
t_gen_test_key(void *a)
{
    struct kctx_arg *k = a;
    rlog_n = 0;
    rlog_on = true;
    generate_test_crypto_random_key(&k->kt, k->ctx, "probe");
    rlog_on = false;
}

static void
p_rlog(void *a)
{
    rlog_register("rand_bytes");
}

static void
m_gen_test_key(void)
{
    struct kctx_arg *k = kctx_arg_new();
    sp_measure("generate_test_crypto_random_key", t_gen_test_key, k, p_rlog);
    kctx_arg_free(k);
}

/* ---- M14 write_key_file / M16 write_pem_key_file ---- */
static char probe_file[512];

static void
t_write_key_file(void *a)
{
    rlog_n = 0;
    rlog_on = true;
    write_key_file(2, probe_file);
    rlog_on = false;
}

static void
t_write_pem_key_file(void *a)
{
    rlog_n = 0;
    rlog_on = true;
    write_pem_key_file(probe_file, "OpenVPN tls-crypt-v2 server key");
    rlog_on = false;
}

static void
m_write_key_file(void)
{
    sp_measure("write_key_file (--genkey secret)", t_write_key_file, NULL, p_rlog);
    unlink(probe_file);
    sp_measure("write_pem_key_file (--genkey tls-crypt-v2-server)", t_write_pem_key_file, NULL,
               p_rlog);
    unlink(probe_file);
}

/* ---- M15 ssl_tls1_PRF ---- */
struct prf_arg
{
    uint8_t *seed, *secret, *out;
};

static void
t_prf(void *a)
{
    struct prf_arg *p = a;
    ssl_tls1_PRF(p->seed, 64, p->secret, 48, p->out, 48);
}

static void
p_prf(void *a)
{
    struct prf_arg *p = a;
    sp_add_ref("PRF output", p->out, 48);
}

static void
m_prf(void)
{
    struct prf_arg *p = calloc(1, sizeof(*p));
    p->seed = malloc(64);
    p->secret = malloc(48);
    p->out = calloc(1, 48);
    sp_fill_random(p->seed, 64);
    sp_fill_random(p->secret, 48);
    sp_add_ref("PRF secret", p->secret, 48);
    sp_measure("ssl_tls1_PRF (TLS 1.0 PRF)", t_prf, p, p_prf);
    free(p->seed);
    free(p->secret);
    free(p->out);
    free(p);
}

int
main(int argc, char **argv)
{
    openvpn_unit_test_setup();
    sp_init(argc, argv);
    const char *wd = getenv("SP_WORKDIR");
    snprintf(probe_file, sizeof(probe_file), "%s/probe-key.tmp", wd ? wd : ".");

    sp_selftest();

    m_hkdf(32);
    m_hkdf(20);
    m_hkdf(64);
    m_label();
    m_derive();
    m_epoch_init();
    m_key_iterate();
    m_epoch_iterate_send();
    m_epoch_replace_recv();
    m_init_bi();
    m_init_ctx();
    m_read_openvpn_key();
    m_read_key_file();
    m_gen_test_key();
    m_write_key_file();
    m_prf();

    printf("[probe] %-6s probe_crypto: %zu measured, %zu with residue\n", sp_tag,
           sp_total_measures, sp_total_leaky);
    if (sp_out)
    {
        fclose(sp_out);
    }
    return 0;
}
