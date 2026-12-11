/* A channel that carries handles (openkal.channel, openkal 0.26.3), through the
 * runner (0.7.6). The names are imported weakly, so the image requires no
 * interface for them (SPEC 12.4): on a runner that binds none --- one older than
 * 0.7.6, or over an implementation without channels --- each is zero and the
 * image says so. Where they are bound, a channel is sent on a channel and the
 * receiver's copy answers its peer.
 *
 *   okrun channel.oke
 *       `channel: not bound', `channel: failed (N)' or `channel: round trip'
 */
typedef unsigned long kal_uintptr;
typedef long kal_intptr;
struct kal_stream { kal_uintptr h; };
struct kal_channel { kal_uintptr h; };
struct kal_carried { kal_uintptr kind; kal_uintptr h; };
#define KAL_CARRY_CHANNEL 4u

struct kal_stream kal_stdout(void);
kal_intptr kal_stream_write(struct kal_stream, const void*, kal_uintptr);
__attribute__((weak)) int kal_channel_pair(struct kal_channel*, struct kal_channel*);
__attribute__((weak)) int kal_channel_send(struct kal_channel, const void*, kal_uintptr, const struct kal_carried*,
                                           kal_uintptr);
__attribute__((weak)) int kal_channel_receive(struct kal_channel, void*, kal_uintptr, kal_uintptr*,
                                              struct kal_carried*, kal_uintptr, kal_uintptr*);
__attribute__((weak)) void kal_channel_close(struct kal_channel);

static kal_uintptr length(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; return n; }
static void say(const char* s) { kal_stream_write(kal_stdout(), s, length(s)); }
static int failed(int rc) {
    char d[8]; int n = 0;
    say("channel: failed (");
    do { d[n++] = (char)('0' + rc % 10); rc /= 10; } while (rc && n < 7);
    char out[8]; int k = 0;
    while (n) out[k++] = d[--n];
    kal_stream_write(kal_stdout(), out, (kal_uintptr)k);
    say(")\n");
    return 1;
}

__attribute__((visibility("default"))) int ok_main(void) {
    if (!kal_channel_pair || !kal_channel_send || !kal_channel_receive || !kal_channel_close) {
        say("channel: not bound\n");
        return 0;
    }
    struct kal_channel a, b, c, d;
    int rc = kal_channel_pair(&a, &b);
    if (rc) return failed(rc);
    if ((rc = kal_channel_pair(&c, &d))) return failed(rc);
    const struct kal_carried sent = { KAL_CARRY_CHANNEL, d.h };
    if ((rc = kal_channel_send(a, "ping", 4, &sent, 1))) return failed(rc);
    kal_channel_close(d);
    char buf[8];
    struct kal_carried got[2];
    kal_uintptr len = 0, count = 0;
    if ((rc = kal_channel_receive(b, buf, sizeof buf, &len, got, 2, &count))) return failed(rc);
    if (len != 4 || count != 1 || got[0].kind != KAL_CARRY_CHANNEL) return failed(99);
    const struct kal_channel copy = { got[0].h };
    if ((rc = kal_channel_send(c, "pong", 4, 0, 0))) return failed(rc);
    if ((rc = kal_channel_receive(copy, buf, sizeof buf, &len, 0, 0, &count))) return failed(rc);
    if (len != 4 || buf[0] != 'p' || buf[1] != 'o') return failed(98);
    kal_channel_close(copy);
    kal_channel_close(c);
    kal_channel_close(a);
    kal_channel_close(b);
    say("channel: round trip\n");
    return 0;
}
