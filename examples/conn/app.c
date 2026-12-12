/* A connection that carries handles (openkal.conn's message shape with handles, openkal 0.27),
 * through the runner (0.8.0). The names are imported weakly, so the image requires no interface
 * for them (SPEC 12.4): on a runner that binds none --- over an implementation without
 * openkal.conn --- each is zero and the image says so. Where they are bound, a connection is sent
 * on a connection and the receiver's copy answers its peer.
 *
 *   okrun conn.oke
 *       `conn: not bound', `conn: failed (N)' or `conn: round trip'
 */
typedef unsigned long kal_uintptr;
typedef long kal_intptr;
struct kal_stream { kal_uintptr h; };
struct kal_conn { kal_uintptr h; };
struct kal_handle { kal_uintptr kind; kal_uintptr h; };
struct kal_message { kal_uintptr size; void* bytes; kal_uintptr len; struct kal_handle* handles; kal_uintptr count; };
#define KAL_KIND_CONN 4u
#define KAL_CONN_MESSAGE 1u
#define KAL_CONN_HANDLES 2u

struct kal_stream kal_stdout(void);
kal_intptr kal_stream_write(struct kal_stream, const void*, kal_uintptr);
void kal_close(struct kal_handle);
__attribute__((weak)) int kal_conn_pair(kal_uintptr, struct kal_conn*, struct kal_conn*);
__attribute__((weak)) int kal_conn_send(struct kal_conn, const struct kal_message*, kal_uintptr*);
__attribute__((weak)) int kal_conn_recv(struct kal_conn, struct kal_message*);

static kal_uintptr length(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; return n; }
static void say(const char* s) { kal_stream_write(kal_stdout(), s, length(s)); }
static void release(struct kal_conn c) { struct kal_handle h = { KAL_KIND_CONN, c.h }; kal_close(h); }
static int failed(int rc) {
    char d[8]; int n = 0;
    say("conn: failed (");
    do { d[n++] = (char)('0' + rc % 10); rc /= 10; } while (rc && n < 7);
    char out[8]; int k = 0;
    while (n) out[k++] = d[--n];
    kal_stream_write(kal_stdout(), out, (kal_uintptr)k);
    say(")\n");
    return 1;
}
static int send(struct kal_conn c, const char* bytes, kal_uintptr len, struct kal_handle* hs, kal_uintptr n) {
    struct kal_message m = { sizeof m, (void*)bytes, len, hs, n };
    kal_uintptr sent = 0;
    return kal_conn_send(c, &m, &sent);
}

__attribute__((visibility("default"))) int ok_main(void) {
    if (!kal_conn_pair || !kal_conn_send || !kal_conn_recv) {
        say("conn: not bound\n");
        return 0;
    }
    const kal_uintptr shape = KAL_CONN_MESSAGE | KAL_CONN_HANDLES;
    struct kal_conn a, b, c, d;
    int rc = kal_conn_pair(shape, &a, &b);
    if (rc) return failed(rc);
    if ((rc = kal_conn_pair(shape, &c, &d))) return failed(rc);
    struct kal_handle sent = { KAL_KIND_CONN, d.h };
    if ((rc = send(a, "ping", 4, &sent, 1))) return failed(rc);
    release(d);
    char buf[8];
    struct kal_handle got[2];
    struct kal_message m = { sizeof m, buf, sizeof buf, got, 2 };
    if ((rc = kal_conn_recv(b, &m))) return failed(rc);
    if (m.len != 4 || m.count != 1 || got[0].kind != KAL_KIND_CONN) return failed(99);
    const struct kal_conn copy = { got[0].h };
    if ((rc = send(c, "pong", 4, 0, 0))) return failed(rc);
    struct kal_message back = { sizeof back, buf, sizeof buf, 0, 0 };
    if ((rc = kal_conn_recv(copy, &back))) return failed(rc);
    if (back.len != 4 || buf[0] != 'p' || buf[1] != 'o') return failed(98);
    release(copy);
    release(c);
    release(a);
    release(b);
    say("conn: round trip\n");
    return 0;
}
