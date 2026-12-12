/* What a C library above openkal reads of the network (0.7.5): the name servers
 * in /etc/resolv.conf and the trust roots under the names a TLS library looks
 * at, reached as such a library reaches an absolute name --- beneath the
 * supplied directory whose name is the longest prefix of it. On Linux, macOS and
 * FreeBSD they are the system's own files beneath `/'. On Windows they are the
 * directory openkal-windows 0.23.4 supplies as `/etc', written from the system's
 * name servers and roots; a runner over an earlier implementation has no such
 * directory, and an image's every name went to 127.0.0.1 and no root was
 * trusted (mcpplibs/openkal#73).
 *
 *   okrun names.oke
 *       `names: name servers N, roots PATH' (status 0), or
 *       `names: no name server' or `names: no trust roots' (status 1)
 */
typedef unsigned long kal_uintptr;
typedef long kal_intptr;
typedef unsigned long long kal_u64;
struct kal_stream { kal_uintptr h; };
struct kal_dir { kal_uintptr h; };
struct kal_file { kal_uintptr h; };

struct kal_stream kal_stdout(void);
kal_intptr kal_stream_write(struct kal_stream, const void*, kal_uintptr);
kal_uintptr kal_fs_preopen_count(void);
int kal_fs_preopen(kal_uintptr, struct kal_dir*, char*, kal_uintptr, kal_uintptr*);
int kal_fs_open(struct kal_dir, const char*, kal_uintptr, kal_uintptr, struct kal_file*);
kal_intptr kal_fs_read_at(struct kal_file, void*, kal_uintptr, kal_u64);
struct kal_handle { kal_uintptr kind; kal_uintptr h; };
void kal_close(struct kal_handle);
#define KAL_KIND_FILE 3ul

#define KAL_OPEN_READ 1ul

static kal_uintptr length(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; return n; }
static void say(const char* s) { kal_stream_write(kal_stdout(), s, length(s)); }
static void number(unsigned long v) {
    char d[24]; int n = 0;
    do { d[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    char out[24]; int k = 0;
    while (n) out[k++] = d[--n];
    out[k] = 0;
    say(out);
}

/* The supplied directory whose name is the longest prefix of `abs' ending at a
 * separator, and the rest of the name beneath it. */
static int beneath(const char* abs, struct kal_dir* dir, const char** rest) {
    const kal_uintptr count = kal_fs_preopen_count();
    kal_uintptr best = 0;
    int found = 0;
    for (kal_uintptr i = 0; i < count; ++i) {
        char name[512];
        kal_uintptr len = 0;
        struct kal_dir d;
        if (kal_fs_preopen(i, &d, name, sizeof name, &len) != 0 || len == 0 || len >= sizeof name) continue;
        kal_uintptr k = 0;
        while (k < len && abs[k] && abs[k] == name[k]) ++k;
        if (k != len) continue;
        if (name[len - 1] != '/' && abs[len] != 0 && abs[len] != '/') continue;
        if (found && len <= best) continue;
        best = len;
        found = 1;
        *dir = d;
    }
    if (!found) return 0;
    const char* r = abs + best;
    while (*r == '/') ++r;
    *rest = r;
    return 1;
}

static char head[65536];

/* The first bytes of the file an absolute name reaches, terminated; -1 where it
 * does not open. */
static kal_intptr read_head(const char* abs) {
    struct kal_dir d;
    const char* rest;
    if (!beneath(abs, &d, &rest)) return -1;
    struct kal_file f;
    if (kal_fs_open(d, rest, length(rest), KAL_OPEN_READ, &f) != 0) return -1;
    kal_uintptr got = 0;
    while (got < sizeof head - 1) {
        const kal_intptr n = kal_fs_read_at(f, head + got, sizeof head - 1 - got, got);
        if (n <= 0) break;
        got += (kal_uintptr)n;
    }
    { struct kal_handle fh = { KAL_KIND_FILE, (f).h }; kal_close(fh); }
    head[got] = 0;
    return (kal_intptr)got;
}

static int starts(const char* s, const char* with) {
    while (*with) if (*s++ != *with++) return 0;
    return 1;
}

static int contains(const char* s, const char* what) {
    for (; *s; ++s) if (starts(s, what)) return 1;
    return 0;
}

__attribute__((visibility("default"))) int ok_main(void) {
    unsigned long servers = 0;
    if (read_head("/etc/resolv.conf") >= 0) {
        for (const char* p = head; *p;) {
            if (starts(p, "nameserver") && (p[10] == ' ' || p[10] == '\t')) ++servers;
            while (*p && *p != '\n') ++p;
            if (*p) ++p;
        }
    }
    if (servers == 0) { say("names: no name server\n"); return 1; }

    /* The names a TLS library above openkal reads its roots from. */
    static const char* const bundles[] = {
        "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem",
    };
    const char* roots = 0;
    for (unsigned i = 0; i < sizeof bundles / sizeof bundles[0] && !roots; ++i)
        if (read_head(bundles[i]) > 0 && contains(head, "-----BEGIN CERTIFICATE-----")) roots = bundles[i];
    if (!roots) { say("names: no trust roots\n"); return 1; }

    say("names: name servers "); number(servers); say(", roots "); say(roots); say("\n");
    return 0;
}
