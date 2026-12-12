/* The secret the environment keeps for the user (openkal.secret, openkal
 * 0.26.2), through the runner (0.7.4). The five names are imported weakly, so
 * the image requires no interface for them (SPEC 12.4): on a runner that binds
 * none --- one older than 0.7.4, or over an implementation without a store ---
 * each is zero and the image says so. Where the store opens and
 * OKRUN_SECRET_WRITES=1 says it is the run's own (a private session bus, a CI
 * runner's keychain or credentials), a secret with a zero byte in it is put
 * under an account no other run names, read back, and removed.
 *
 *   okrun secret.oke
 *       `secret: not bound', `secret: no store (N)', `secret: opened' or
 *       `secret: round trip'
 */
typedef unsigned long kal_uintptr;
typedef long kal_intptr;
struct kal_stream { kal_uintptr h; };
struct kal_secret_store { kal_uintptr h; };

struct kal_stream kal_stdout(void);
kal_intptr kal_stream_write(struct kal_stream, const void*, kal_uintptr);
kal_intptr kal_env_var(const char*, kal_uintptr, char*, kal_uintptr);
int kal_random_fill(void*, kal_uintptr);
__attribute__((weak)) int kal_secret_open(struct kal_secret_store*);
struct kal_handle { kal_uintptr kind; kal_uintptr h; };
void kal_close(struct kal_handle);   /* the core's (openkal 0.27): bound wherever the image runs */
#define KAL_KIND_SECRET 8ul
__attribute__((weak)) int kal_secret_put(struct kal_secret_store, const char*, kal_uintptr, const char*, kal_uintptr,
                                         const void*, kal_uintptr);
__attribute__((weak)) kal_intptr kal_secret_get(struct kal_secret_store, const char*, kal_uintptr, const char*,
                                                kal_uintptr, void*, kal_uintptr);
__attribute__((weak)) int kal_secret_remove(struct kal_secret_store, const char*, kal_uintptr, const char*,
                                            kal_uintptr);

static kal_uintptr length(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; return n; }
static void say(const char* s) { kal_stream_write(kal_stdout(), s, length(s)); }
static void number(long v) {
    char d[24]; int n = 0;
    unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    do { d[n++] = (char)('0' + u % 10); u /= 10; } while (u);
    if (v < 0) say("-");
    char out[24]; int k = 0;
    while (n) out[k++] = d[--n];
    out[k] = 0;
    say(out);
}

static const char service[] = "openkal-image-example";
static const char secret[] = "a secret\0beside a zero";

static int failed(const char* step, long rc) {
    say("secret: round trip failed at "); say(step); say(" ("); number(rc); say(")\n");
    return 1;
}

__attribute__((visibility("default"))) int ok_main(void) {
    if (!kal_secret_open || !kal_secret_put || !kal_secret_get || !kal_secret_remove) {
        say("secret: not bound\n");
        return 0;
    }
    struct kal_secret_store s;
    const int opened = kal_secret_open(&s);
    if (opened != 0) { say("secret: no store ("); number(opened); say(")\n"); return 0; }
    char v[4];
    if (kal_env_var("OKRUN_SECRET_WRITES", 19, v, sizeof v) != 1 || v[0] != '1') {
        say("secret: opened\n");
        { struct kal_handle sh = { KAL_KIND_SECRET, (s).h }; kal_close(sh); }
        return 0;
    }
    /* "example-" and sixteen hexadecimal digits from the environment's source. */
    char account[32] = "example-";
    unsigned char r[8];
    if (kal_random_fill(r, sizeof r) != 0) return failed("random", -1);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) { account[8 + 2 * i] = hex[r[i] >> 4]; account[9 + 2 * i] = hex[r[i] & 15]; }
    const kal_uintptr an = 24, sn = sizeof service - 1, len = sizeof secret - 1;

    int rc = kal_secret_put(s, service, sn, account, an, secret, len);
    if (rc != 0) return failed("put", rc);
    char back[64];
    const kal_intptr n = kal_secret_get(s, service, sn, account, an, back, sizeof back);
    int same = n == (kal_intptr)len;
    for (kal_uintptr i = 0; same && i < len; ++i) same = back[i] == secret[i];
    if (!same) { kal_secret_remove(s, service, sn, account, an); return failed("get", n); }
    rc = kal_secret_remove(s, service, sn, account, an);
    if (rc != 0) return failed("remove", rc);
    const kal_intptr gone = kal_secret_get(s, service, sn, account, an, back, sizeof back);
    if (gone != -9) return failed("get after remove", gone);   /* kal_err_not_found */
    { struct kal_handle sh = { KAL_KIND_SECRET, (s).h }; kal_close(sh); }
    say("secret: round trip\n");
    return 0;
}
