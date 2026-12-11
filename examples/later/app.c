/* An operation a patch added to an interface (openkal clause 8), through the
 * runner (0.7.7): kal_process_job_foreground, which openkal 0.26.3 added to
 * openkal.process. An implementation of 0.26.2 provides the interface without
 * it and conforms; the runner then answers the call kal_err_not_supported (7),
 * the refusal the patch admits, rather than failing to link. Imported weakly,
 * as an image does a name newer than the version it requires.
 *
 *   okrun later.oke
 *       `later: not bound' (a runner older than 0.7.6) or `later: answered N'
 */
typedef unsigned long kal_uintptr;
struct kal_stream { kal_uintptr h; };
struct kal_job;

struct kal_stream kal_stdout(void);
struct kal_stream kal_stdin(void);
long kal_stream_write(struct kal_stream, const void*, kal_uintptr);
__attribute__((weak)) int kal_process_job_foreground(struct kal_stream, const struct kal_job*);

static kal_uintptr length(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; return n; }
static void say(const char* s) { kal_stream_write(kal_stdout(), s, length(s)); }

__attribute__((visibility("default"))) int ok_main(void) {
    if (!kal_process_job_foreground) { say("later: not bound\n"); return 0; }
    int rc = kal_process_job_foreground(kal_stdin(), 0);
    char d[12]; int n = 0;
    unsigned v = rc < 0 ? (unsigned)-rc : (unsigned)rc;
    do { d[n++] = (char)('0' + v % 10); v /= 10; } while (v && n < 11);
    char out[16]; int k = 0;
    if (rc < 0) out[k++] = '-';
    while (n) out[k++] = d[--n];
    out[k++] = '\n';
    say("later: answered ");
    kal_stream_write(kal_stdout(), out, (kal_uintptr)k);
    return 0;
}
