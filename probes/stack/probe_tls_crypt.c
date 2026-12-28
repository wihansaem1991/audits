/*
 * probe_tls_crypt.c -- measurement only, NOT for upstream.
 * Reuses test_tls_crypt.c (which #includes tls_crypt.c) with its main renamed,
 * so the static tls-crypt-v2 functions can be called directly.
 * Keys are filled from /dev/urandom, not from the predictable wrapped
 * rand_bytes() of the test file.
 */
#define main test_tls_crypt_main
#include "test_tls_crypt.c"
#undef main

#include "stackprobe.h"

#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"

struct v2_arg
{
    struct gc_arena gc;
    struct key *srv_key;        /* raw server key */
    struct key2 *kc;            /* raw client key Kc */
    struct key_ctx *srv_ctx;    /* loaded server key */
    struct buffer srv_pem;      /* PEM of server key */
    struct buffer cli_pem;      /* PEM of Kc || WKc */
    struct buffer wkc;          /* WKc */
    struct buffer metadata;
    /* outputs */
    struct key_ctx *out_ctx;
    struct key_ctx_bi *out_bi;
    struct key2 *out_k2;
    struct buffer out_buf;
    struct tls_wrap_ctx *wrap;
    struct buffer pkt;
};

static struct v2_arg *
v2_new(void)
{
    struct v2_arg *v = calloc(1, sizeof(*v));
    v->gc = gc_new();
    v->srv_key = calloc(1, sizeof(*v->srv_key));
    v->kc = calloc(1, sizeof(*v->kc));
    v->srv_ctx = calloc(1, sizeof(*v->srv_ctx));
    v->out_ctx = calloc(1, sizeof(*v->out_ctx));
    v->out_bi = calloc(1, sizeof(*v->out_bi));
    v->out_k2 = calloc(1, sizeof(*v->out_k2));
    v->wrap = calloc(1, sizeof(*v->wrap));

    sp_fill_random((uint8_t *)v->srv_key, sizeof(*v->srv_key));
    v->kc->n = 2;
    sp_fill_random((uint8_t *)v->kc->keys, sizeof(v->kc->keys));

    struct buffer src;
    buf_set_read(&src, (const uint8_t *)v->srv_key, sizeof(*v->srv_key));
    v->srv_pem = alloc_buf_gc(1024, &v->gc);
    assert_true(crypto_pem_encode(tls_crypt_v2_srv_pem_name, &v->srv_pem, &src, &v->gc));
    buf_null_terminate(&v->srv_pem);

    tls_crypt_v2_init_server_key(v->srv_ctx, true, BSTR(&v->srv_pem), true);

    v->metadata = alloc_buf_gc(16, &v->gc);
    buf_write_u8(&v->metadata, TLS_CRYPT_METADATA_TYPE_USER);
    buf_write(&v->metadata, "probe-meta", 10);

    v->wkc = alloc_buf_gc(TLS_CRYPT_V2_MAX_WKC_LEN, &v->gc);
    assert_true(tls_crypt_v2_wrap_client_key(&v->wkc, v->kc, &v->metadata, v->srv_ctx, &v->gc));

    struct buffer kc_wkc = alloc_buf_gc(TLS_CRYPT_V2_CLIENT_KEY_LEN + TLS_CRYPT_V2_MAX_WKC_LEN, &v->gc);
    buf_write(&kc_wkc, v->kc->keys, sizeof(v->kc->keys));
    buf_copy(&kc_wkc, &v->wkc);
    v->cli_pem = alloc_buf_gc(4096, &v->gc);
    assert_true(crypto_pem_encode(tls_crypt_v2_cli_pem_name, &v->cli_pem, &kc_wkc, &v->gc));
    buf_null_terminate(&v->cli_pem);

    v->out_buf = alloc_buf_gc(TLS_CRYPT_V2_MAX_WKC_LEN, &v->gc);
    return v;
}

static void
v2_free(struct v2_arg *v)
{
    free_key_ctx(v->srv_ctx);
    free_key_ctx(v->out_ctx);
    free_key_ctx_bi(v->out_bi);
    tls_wrap_free(v->wrap);
    free(v->srv_key);
    free(v->kc);
    free(v->srv_ctx);
    free(v->out_ctx);
    free(v->out_bi);
    free(v->out_k2);
    free(v->wrap);
    gc_free(&v->gc);
    free(v);
}

static void
add_kc(const struct key2 *k2)
{
    sp_add_copy("Kc keys[0].cipher", k2->keys[0].cipher, 64);
    sp_add_copy("Kc keys[0].hmac", k2->keys[0].hmac, 64);
    sp_add_copy("Kc keys[1].cipher", k2->keys[1].cipher, 64);
    sp_add_copy("Kc keys[1].hmac", k2->keys[1].hmac, 64);
}

static void
t_init_server(void *a)
{
    struct v2_arg *v = a;
    tls_crypt_v2_init_server_key(v->out_ctx, false, BSTR(&v->srv_pem), true);
}

static void
t_init_client(void *a)
{
    struct v2_arg *v = a;
    struct buffer wkc_buf = { 0 };
    tls_crypt_v2_init_client_key(v->out_bi, v->out_k2, &wkc_buf, BSTR(&v->cli_pem), true);
    buf_clear(&wkc_buf);
    free_buf(&wkc_buf);
}

static void
t_wrap(void *a)
{
    struct v2_arg *v = a;
    struct buffer w = alloc_buf_gc(TLS_CRYPT_V2_MAX_WKC_LEN, &v->gc);
    tls_crypt_v2_wrap_client_key(&w, v->kc, &v->metadata, v->srv_ctx, &v->gc);
}

static void
t_unwrap(void *a)
{
    struct v2_arg *v = a;
    buf_reset_len(&v->out_buf);
    tls_crypt_v2_unwrap_client_key(v->out_k2, &v->out_buf, v->wkc, v->srv_ctx);
}

static void
t_extract(void *a)
{
    struct v2_arg *v = a;
    struct buffer tmp = v->pkt;
    tls_crypt_v2_extract_client_key(&tmp, v->wrap, NULL);
}

static void
m_v2(void)
{
    struct v2_arg *v = v2_new();
    sp_add_copy("server key .cipher", v->srv_key->cipher, 64);
    sp_add_copy("server key .hmac", v->srv_key->hmac, 64);
    sp_measure("tls_crypt_v2_init_server_key", t_init_server, v, NULL);

    add_kc(v->kc);
    sp_measure("tls_crypt_v2_init_client_key", t_init_client, v, NULL);

    add_kc(v->kc);
    sp_measure("tls_crypt_v2_wrap_client_key (static)", t_wrap, v, NULL);

    add_kc(v->kc);
    sp_measure("tls_crypt_v2_unwrap_client_key (static)", t_unwrap, v, NULL);

    /* full server-side path: CONTROL_WKC_V1 pseudo packet */
    v->pkt = alloc_buf_gc(BLENZ(&v->wkc) + 1, &v->gc);
    buf_write_u8(&v->pkt, 0x50);
    buf_copy(&v->pkt, &v->wkc);
    v->wrap->mode = TLS_WRAP_CRYPT;
    v->wrap->tls_crypt_v2_server_key = *v->srv_ctx;
    add_kc(v->kc);
    sp_measure("tls_crypt_v2_extract_client_key", t_extract, v, NULL);
    /* the server key ctx is shared with v->srv_ctx; do not free it twice */
    CLEAR(v->wrap->tls_crypt_v2_server_key);
    v2_free(v);
}

/* ---- dynamic tls-crypt (key_state_export_keying_material mocked to 0xba) ---- */
struct dyn_arg
{
    struct tls_session *session;
    struct tls_options *opt;
};

static void
t_dyn(void *a)
{
    struct dyn_arg *d = a;
    tls_session_generate_dynamic_tls_crypt_key(d->session);
}

static void
m_dyn(void)
{
    struct dyn_arg *d = calloc(1, sizeof(*d));
    d->session = calloc(1, sizeof(*d->session));
    d->opt = calloc(1, sizeof(*d->opt));
    d->opt->replay_window = 32;
    d->opt->replay_time = 60;
    d->opt->frame.buf.payload_size = 512;
    d->session->opt = d->opt;
    d->session->tls_wrap.mode = TLS_WRAP_CRYPT;
    d->session->tls_wrap.original_wrap_keydata.n = 2;
    sp_fill_random((uint8_t *)d->session->tls_wrap.original_wrap_keydata.keys,
                   sizeof(d->session->tls_wrap.original_wrap_keydata.keys));

    struct key2 *exp = calloc(1, sizeof(*exp));
    exp->n = 2;
    memset(exp->keys, 0xba, sizeof(exp->keys));
    xor_key2(exp, &d->session->tls_wrap.original_wrap_keydata);
    sp_add_copy("rengokeys[0].cipher", exp->keys[0].cipher, 64);
    sp_add_copy("rengokeys[0].hmac", exp->keys[0].hmac, 64);
    sp_add_copy("rengokeys[1].cipher", exp->keys[1].cipher, 64);
    sp_add_copy("rengokeys[1].hmac", exp->keys[1].hmac, 64);
    sp_measure("tls_session_generate_dynamic_tls_crypt_key", t_dyn, d, NULL);

    tls_wrap_free(&d->session->tls_wrap_reneg);
    secure_memzero(exp, sizeof(*exp));
    free(exp);
    free(d->session);
    free(d->opt);
    free(d);
}

int
main(int argc, char **argv)
{
    openvpn_unit_test_setup();
    sp_init(argc, argv);
    sp_selftest();
    m_v2();
    m_dyn();
    printf("[probe] %-6s probe_tls_crypt: %zu measured, %zu with residue\n", sp_tag,
           sp_total_measures, sp_total_leaky);
    if (sp_out)
    {
        fclose(sp_out);
    }
    return 0;
}
