/*
 * probe_auth_token.c -- measurement only, NOT for upstream.
 * Reuses test_auth_token.c (which #includes auth_token.c) with its main
 * renamed, so the test context setup/teardown and mocks can be reused.
 */
#define main test_auth_token_main
#include "test_auth_token.c"
#undef main

#include <openssl/hmac.h>
#include <openssl/evp.h>

#include "stackprobe.h"

#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"

struct at_arg
{
    struct test_context *ctx;
    uint8_t *srv_key;    /* raw 128 byte auth-token secret */
    struct buffer pem;   /* its PEM */
    struct gc_arena gc;
    struct key_ctx *out; /* for auth_token_init_secret */
    uint8_t *raw;        /* decoded token, TOKEN_DATA_LEN */
    unsigned int verify_ret;
};

static struct at_arg *
at_new(void)
{
    struct at_arg *a = calloc(1, sizeof(*a));
    void *state = NULL;
    setup(&state);
    a->ctx = state;
    a->gc = gc_new();
    a->srv_key = malloc(sizeof(struct key));
    a->out = calloc(1, sizeof(*a->out));
    a->raw = calloc(1, 128);
    sp_fill_random(a->srv_key, sizeof(struct key));

    struct buffer src;
    buf_set_read(&src, a->srv_key, sizeof(struct key));
    a->pem = alloc_buf_gc(1024, &a->gc);
    assert_true(crypto_pem_encode(auth_token_pem_name, &a->pem, &src, &a->gc));
    buf_null_terminate(&a->pem);

    /* use the random secret for the tests below */
    free_key_ctx(&a->ctx->multi.opt.auth_token_key);
    auth_token_init_secret(&a->ctx->multi.opt.auth_token_key, BSTR(&a->pem), true);
    now = 1766500000;
    return a;
}

static void
at_free(struct at_arg *a)
{
    void *state = a->ctx;
    teardown(&state);
    free_key_ctx(a->out);
    free(a->out);
    secure_memzero(a->srv_key, sizeof(struct key));
    free(a->srv_key);
    free(a->raw);
    gc_free(&a->gc);
    free(a);
}

/* HMAC-SHA256 with the auth-token key (first 32 bytes of key.hmac) */
static void
expected_hmac(const struct at_arg *a, const char *username, const uint8_t *data28, uint8_t *out)
{
    const struct key *k = (const struct key *)a->srv_key;
    uint8_t msg[512];
    size_t ul = strlen(username);
    memcpy(msg, username, ul);
    memcpy(msg + ul, data28, TOKEN_DATA_LEN - 32);
    unsigned int olen = 32;
    HMAC(EVP_sha256(), k->hmac, 32, msg, ul + TOKEN_DATA_LEN - 32, out, &olen);
}

static void
decode_token(struct at_arg *a, const char *token)
{
    int n = openvpn_base64_decode(token + strlen(SESSION_ID_PREFIX), a->raw, 128);
    assert_int_equal(n, TOKEN_DATA_LEN);
}

static void
t_init_secret(void *p)
{
    struct at_arg *a = p;
    auth_token_init_secret(a->out, BSTR(&a->pem), true);
}

static void
t_generate(void *p)
{
    struct at_arg *a = p;
    generate_auth_token(&a->ctx->up, &a->ctx->multi);
}

static void
p_generate(void *p)
{
    struct at_arg *a = p;
    decode_token(a, a->ctx->multi.auth_token);
    sp_add_ref("token session id", a->raw, AUTH_TOKEN_SESSION_ID_LEN);
    sp_add_ref("token HMAC", a->raw + TOKEN_DATA_LEN - 32, 32);
}

static void
t_verify(void *p)
{
    struct at_arg *a = p;
    a->verify_ret = verify_auth_token(&a->ctx->up, &a->ctx->multi, a->ctx->session);
}

struct chk_arg
{
    hmac_ctx_t *ctx;
    uint8_t *data;
    const char *user;
    bool ok;
};

static void
t_check_hmac(void *p)
{
    struct chk_arg *c = p;
    c->ok = check_hmac_token(c->ctx, c->data, c->user);
}

/* A6: check_hmac_token() alone, with attacker chosen data */
static void
m_check_hmac(void)
{
    struct at_arg *a = at_new();
    struct chk_arg *c = calloc(1, sizeof(*c));
    c->ctx = a->ctx->multi.opt.auth_token_key.hmac;
    c->data = malloc(TOKEN_DATA_LEN);
    c->user = "test user name";
    sp_fill_random(c->data, TOKEN_DATA_LEN);
    uint8_t *mac = malloc(32);
    expected_hmac(a, c->user, c->data, mac);
    sp_add_copy("valid HMAC for forged data", mac, 32);
    sp_measure("check_hmac_token (static, alone, forged)", t_check_hmac, c, NULL);
    printf("[probe]        check_hmac_token(forged) returned %d\n", c->ok);
    free(mac);
    free(c->data);
    free(c);
    at_free(a);
}

static void
m_auth_token(void)
{
    struct at_arg *a = at_new();

    /* A1: loading the secret */
    sp_add_copy("auth-token secret .cipher", a->srv_key, 64);
    sp_add_copy("auth-token secret .hmac", a->srv_key + 64, 64);
    sp_measure("auth_token_init_secret (inline PEM)", t_init_secret, a, NULL);

    /* A2: first token */
    sp_measure("generate_auth_token (new session)", t_generate, a, p_generate);

    /* A3: renewal keeps the session id of auth_token_initial */
    now += 60;
    sp_measure("generate_auth_token (renewal)", t_generate, a, p_generate);

    /* A4: verify our valid token */
    strcpy(a->ctx->up.password, a->ctx->multi.auth_token);
    decode_token(a, a->ctx->multi.auth_token);
    sp_add_copy("token session id", a->raw, AUTH_TOKEN_SESSION_ID_LEN);
    sp_add_copy("token HMAC", a->raw + TOKEN_DATA_LEN - 32, 32);
    sp_measure("verify_auth_token (valid token)", t_verify, a, NULL);
    printf("[probe]        verify_auth_token(valid) returned 0x%x\n", a->verify_ret);

    /* A5: verify a forged token: the expected HMACs for attacker data */
    uint8_t *forged = malloc(TOKEN_DATA_LEN);
    sp_fill_random(forged, TOKEN_DATA_LEN);
    char *b64 = NULL;
    openvpn_base64_encode(forged, TOKEN_DATA_LEN, &b64);
    snprintf(a->ctx->up.password, sizeof(a->ctx->up.password), "%s%s", SESSION_ID_PREFIX, b64);
    free(b64);
    uint8_t *mac_user = malloc(32), *mac_empty = malloc(32);
    expected_hmac(a, a->ctx->up.username, forged, mac_user);
    expected_hmac(a, "", forged, mac_empty);
    sp_add_copy("valid HMAC for forged data (user)", mac_user, 32);
    sp_add_copy("valid HMAC for forged data (\"\")", mac_empty, 32);
    sp_measure("verify_auth_token (forged token)", t_verify, a, NULL);
    printf("[probe]        verify_auth_token(forged) returned 0x%x\n", a->verify_ret);

    free(forged);
    free(mac_user);
    free(mac_empty);
    at_free(a);
}

int
main(int argc, char **argv)
{
    openvpn_unit_test_setup();
    sp_init(argc, argv);
    sp_selftest();
    m_auth_token();
    m_check_hmac();
    printf("[probe] %-6s probe_auth_token: %zu measured, %zu with residue\n", sp_tag,
           sp_total_measures, sp_total_leaky);
    if (sp_out)
    {
        fclose(sp_out);
    }
    return 0;
}
