/* Temporary measurement tests, inserted into test_tls_crypt.c before main(). Not for submission. */
static const uint8_t probe_pat[16] = { 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
                                       0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf };
static __attribute__((noinline)) int
probe_scan_stack(void)
{
    volatile uint8_t buf[65536];
    int found = 0;
    for (size_t i = 0; i + sizeof(probe_pat) <= sizeof(buf); i++)
    {
        size_t j = 0;
        while (j < sizeof(probe_pat) && buf[i + j] == probe_pat[j])
        {
            j++;
        }
        found += (j == sizeof(probe_pat));
    }
    return found;
}
static __attribute__((noinline)) void
probe_wipe_stack(void)
{
    volatile uint8_t buf[65536];
    for (size_t i = 0; i < sizeof(buf); i++)
    {
        buf[i] = 0;
    }
}
static __attribute__((noinline)) void
probe_control_fn(void)
{
    volatile uint8_t local[256];
    for (size_t i = 0; i < sizeof(probe_pat); i++)
    {
        local[100 + i] = probe_pat[i];
    }
}
static void
probe_client_key_stack(void **state)
{
    probe_wipe_stack();
    probe_control_fn();
    int control = probe_scan_stack();
    probe_wipe_stack();
    struct key_ctx_bi key = { 0 };
    struct key2 orig = { 0 };
    struct buffer wkc = { 0 };
    tls_crypt_v2_init_client_key(&key, &orig, &wkc, test_client_key, true);
    int left = probe_scan_stack();
    printf("PROBE control=%d left=%d\n", control, left);
    free_key_ctx_bi(&key);
    buf_clear(&wkc);
    free_buf(&wkc);
    secure_memzero(&orig, sizeof(orig));
}
