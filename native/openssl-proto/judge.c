/* Prototype only, never shipped. Connects to <url> the way the engine does,
 * with system trust as given, and reports whether the certificate callback
 * was asked, whether a login form arrived and whether TLS completed.
 *
 *   judge <url> <trust:on|off> <answer:accept|reject> <expect:asked|not-asked|connected>
 *
 * asked      the callback ran and no form arrived: the library did not accept
 *            the certificate by itself.
 * not-asked  the library accepted the certificate without the callback (the
 *            positive controls: shows a trust source is live).
 * connected  the callback ran, accepted, and the TLS handshake completed.
 * refused    the handshake failed before any certificate was seen.
 * Exits 0 when what happened is what <expect> says.
 *
 * Once TLS has completed the judge cancels, as the test gateway never answers
 * the login request. With JUDGE_LOAD_CONFIG=1 it first loads OpenSSL's
 * configuration itself, which the build does not do on its own: the control
 * that shows a configuration file would act if it were read. */
/* openconnect.h uses SOCKET on Windows, so winsock2.h comes first. */
#ifdef _WIN32
#include <winsock2.h>
#else
#include <unistd.h>
#endif
#include <openconnect.h>
#include <openssl/ssl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct openconnect_info *vpn;
static int asked, forms, connected;
static int accept_cert;
static int cmd_fd = -1;

static void cancel(void)
{
    char c = OC_CMD_CANCEL;
    if (cmd_fd < 0)
        return;
#ifdef _WIN32
    send((SOCKET)cmd_fd, &c, 1, 0);
#else
    if (write(cmd_fd, &c, 1) != 1)
        perror("judge: cancel");
#endif
}

static int validate(void *privdata, const char *reason)
{
    (void)privdata;
    asked++;
    const char *hash = openconnect_get_peer_cert_hash(vpn);
    printf("judge: asked (reason: %s, %s)\n", reason ? reason : "none", hash ? hash : "no hash");
    return accept_cert ? 0 : 1;
}

static int form(void *privdata, struct oc_auth_form *f)
{
    (void)privdata;
    (void)f;
    forms++;
    printf("judge: a login form arrived; cancelling\n");
    return OC_FORM_RESULT_CANCELLED;
}

static void progress(void *privdata, int level, const char *fmt, ...)
{
    char line[1024];
    va_list ap;
    (void)privdata;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (strstr(line, "Connected to HTTPS")) {
        connected = 1;
        cancel();
    }
    printf("  [%d] %s", level, line);
    if (!*line || line[strlen(line) - 1] != '\n')
        printf("\n");
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: judge <url> <on|off> <accept|reject> <asked|not-asked|connected|refused>\n");
        return 2;
    }
    int trust = !strcmp(argv[2], "on");
    accept_cert = !strcmp(argv[3], "accept");
    const char *expect = argv[4];
    setvbuf(stdout, NULL, _IONBF, 0);

    if (getenv("JUDGE_LOAD_CONFIG") && !OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL)) {
        fprintf(stderr, "judge: OpenSSL could not load its configuration\n");
        return 3;
    }
    if (openconnect_init_ssl())
        return 3;
    vpn = openconnect_vpninfo_new("AnyConnect-compatible OpenConnect VPN Agent (judge)", validate,
                                  NULL, form, progress, &asked);
    if (!vpn || openconnect_parse_url(vpn, argv[1]))
        return 3;
    openconnect_set_system_trust(vpn, trust);
    cmd_fd = openconnect_setup_cmd_pipe(vpn);
    int rc = openconnect_obtain_cookie(vpn);
    printf("judge: trust=%s answer=%s obtain_cookie=%d asked=%d forms=%d connected=%d\n", argv[2],
           argv[3], rc, asked, forms, connected);
    openconnect_vpninfo_free(vpn);

    int ok;
    if (!strcmp(expect, "asked"))
        ok = asked > 0 && forms == 0;
    else if (!strcmp(expect, "not-asked"))
        ok = asked == 0 && connected;
    else if (!strcmp(expect, "connected"))
        ok = asked > 0 && connected;
    else if (!strcmp(expect, "refused"))
        ok = asked == 0 && !connected;
    else
        return 2;
    printf("judge: expected %s: %s\n", expect, ok ? "yes" : "NO");
    return ok ? 0 : 1;
}
