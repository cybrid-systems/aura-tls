/* aura-tls native part (aura_ext ABI 1): OpenSSL TLS client over memory BIOs.
 *
 * The socket stays in Aura: the caller feeds ciphertext in with `feed`,
 * calls `handshake`/`read`/`write`, and sends what `drain` returns. That
 * keeps std/socket's fiber-aware recv on the read path (no blocking
 * OpenSSL socket call on a scheduler worker).
 *
 * Exports (owner prefix "aura-tls"):
 *   client  (String Int String String String Int) -> Handle:aura-tls
 *           host, verify (0/1), ca-file ("" = default paths), ca-path,
 *           sni ("" = host), min-version (0 = library default, 12, 13)
 *   feed    (Handle:aura-tls Opaque) -> Int      ciphertext bytes accepted
 *   drain   (Handle:aura-tls) -> Opaque          pending ciphertext (bytes)
 *   handshake (Handle:aura-tls) -> Int           0 done, 1 need-read, 2 need-write
 *   read    (Handle:aura-tls) -> Opaque|Int      plaintext, 1 need-read,
 *                                                2 need-write, 0 closed
 *   write   (Handle:aura-tls Opaque) -> Int      bytes written,
 *                                                -1 need-read, -2 need-write
 *   shutdown (Handle:aura-tls) -> Int            SSL_shutdown result
 *   peer_verified (Handle:aura-tls) -> Int       1 when verification succeeded
 *   verify_result (Handle:aura-tls) -> String    X509 verify result text
 *   version (Handle:aura-tls) -> String          TLS protocol version
 *   cipher  (Handle:aura-tls) -> String          negotiated cipher
 *   error_string () -> String                    last OpenSSL error, for tests
 *
 * A handle is closed by c-close! (SSL_free + SSL_CTX_free). A fatal
 * operation returns an error value with the OpenSSL / verify detail.
 */
#define _POSIX_C_SOURCE 200809L
#include "aura_ext.h"

#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


const uint32_t aura_ext_abi = AURA_EXT_ABI;
const uint32_t aura_ext_value_abi = AURA_VALUE_ABI;
static const aura_host_api* g_host;

typedef struct tls_session {
    SSL_CTX* ctx;
    SSL* ssl;
    BIO* rbio;
    BIO* wbio;
} tls_session;

static aura_v errorf(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    return g_host->make_error(buf);
}

static void session_free(void* ptr) {
    tls_session* s = (tls_session*)ptr;
    if (!s)
        return;
    if (s->ssl)
        SSL_free(s->ssl); /* frees both BIOs */
    if (s->ctx)
        SSL_CTX_free(s->ctx);
    free(s);
}

static tls_session* session_arg(aura_v v) {
    void* p = 0;
    if (g_host->handle_ptr(v, &p) != 0)
        return 0;
    return (tls_session*)p;
}

/* string_data points into the host heap until the next host call: copy */
static char* arg_string(aura_v v) {
    const char* p = 0;
    size_t n = 0;
    char* copy;
    if (g_host->string_data(v, &p, &n) != 0)
        return 0;
    copy = (char*)malloc(n + 1);
    if (!copy)
        return 0;
    memcpy(copy, p, n);
    copy[n] = 0;
    return copy;
}

static int is_ip(const char* host) {
    unsigned char buf[16];
    return inet_pton(AF_INET, host, buf) == 1 || inet_pton(AF_INET6, host, buf) == 1;
}

static void openssl_error(char* out, size_t cap) {
    unsigned long e = ERR_peek_last_error();
    if (e == 0) {
        snprintf(out, cap, "TLS operation failed");
        return;
    }
    ERR_error_string_n(e, out, cap);
}

static aura_v handshake_failure(SSL* ssl) {
    long vr = SSL_get_verify_result(ssl);
    char detail[512];
    if (vr != X509_V_OK) {
        snprintf(detail, sizeof detail, "certificate verify failed: %s",
                 X509_verify_cert_error_string(vr));
        return errorf("aura-tls: %s", detail);
    }
    openssl_error(detail, sizeof detail);
    return errorf("aura-tls: handshake failed: %s", detail);
}

static aura_v io_failure(SSL* ssl, const char* what) {
    long vr = SSL_get_verify_result(ssl);
    char detail[512];
    if (vr != X509_V_OK) {
        snprintf(detail, sizeof detail, "certificate verify failed: %s",
                 X509_verify_cert_error_string(vr));
        return errorf("aura-tls: %s: %s", what, detail);
    }
    openssl_error(detail, sizeof detail);
    return errorf("aura-tls: %s failed: %s", what, detail);
}

static aura_v t_client(const aura_v* args, size_t nargs) {
    char *host = 0, *ca_file = 0, *ca_path = 0, *sni = 0;
    int64_t verify = 0, min_version = 0;
    SSL_CTX* ctx = 0;
    SSL* ssl = 0;
    BIO* rbio = 0;
    BIO* wbio = 0;
    tls_session* s = 0;
    aura_v out = 0;
    if (nargs != 6 || g_host->as_int(args[1], &verify) != 0 ||
        g_host->as_int(args[5], &min_version) != 0) {
        return errorf("aura-tls: client expects (host verify ca-file ca-path sni min-version)");
    }
    host = arg_string(args[0]);
    ca_file = arg_string(args[2]);
    ca_path = arg_string(args[3]);
    sni = arg_string(args[4]);
    if (!host || !ca_file || !ca_path || !sni) {
        out = errorf("aura-tls: client arguments must be strings");
        goto done;
    }
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        out = errorf("aura-tls: SSL_CTX_new failed");
        goto done;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    if (min_version == 13)
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    else if (min_version == 12)
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (verify) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0);
        if (ca_file[0] || ca_path[0]) {
            if (SSL_CTX_load_verify_locations(ctx, ca_file[0] ? ca_file : 0,
                                              ca_path[0] ? ca_path : 0) != 1) {
                out = errorf("aura-tls: cannot load CA file/path");
                goto done;
            }
        } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            out = errorf("aura-tls: cannot load default CA paths");
            goto done;
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);
    }
    ssl = SSL_new(ctx);
    if (!ssl) {
        out = errorf("aura-tls: SSL_new failed");
        goto done;
    }
    SSL_set_connect_state(ssl);
    if (sni[0] && !is_ip(sni)) {
        if (SSL_set_tlsext_host_name(ssl, sni) != 1) {
            out = errorf("aura-tls: cannot set SNI");
            goto done;
        }
    }
    if (verify) {
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
        if (is_ip(host)) {
            if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1) {
                out = errorf("aura-tls: cannot set verification address");
                goto done;
            }
        } else if (X509_VERIFY_PARAM_set1_host(param, host, 0) != 1) {
            out = errorf("aura-tls: cannot set verification host");
            goto done;
        }
    }
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        out = errorf("aura-tls: cannot allocate memory BIOs");
        goto done;
    }
    BIO_set_mem_eof_return(rbio, -1);
    BIO_set_mem_eof_return(wbio, -1);
    SSL_set_bio(ssl, rbio, wbio); /* SSL owns both from here */
    s = (tls_session*)calloc(1, sizeof *s);
    if (!s) {
        out = errorf("aura-tls: out of memory");
        goto done;
    }
    s->ctx = ctx;
    s->ssl = ssl;
    s->rbio = rbio;
    s->wbio = wbio;
    ctx = 0;
    ssl = 0;
    rbio = 0;
    wbio = 0;
    out = g_host->make_handle(s, session_free);
    s = 0; /* the handle owns the session now */
done:
    free(host);
    free(ca_file);
    free(ca_path);
    free(sni);
    if (ssl)
        SSL_free(ssl);
    if (ctx)
        SSL_CTX_free(ctx);
    if (rbio)
        BIO_free(rbio);
    if (wbio)
        BIO_free(wbio);
    free(s);
    return out;
}

static aura_v t_feed(const aura_v* args, size_t nargs) {
    tls_session* s;
    aura_bytes_view bv;
    int wrote;
    if (nargs != 2 || !(s = session_arg(args[0])))
        return errorf("aura-tls: feed expects (session bytes)");
    if (g_host->bytes_view(args[1], &bv) != 0 || (!bv.data && bv.len != 0))
        return errorf("aura-tls: feed expects bytes or a string");
    if (bv.len == 0)
        return g_host->make_int(0);
    ERR_clear_error();
    wrote = BIO_write(s->rbio, bv.data, (int)bv.len);
    if (wrote < 0 || (size_t)wrote != bv.len)
        return errorf("aura-tls: cannot buffer %zu ciphertext bytes", bv.len);
    return g_host->make_int(wrote);
}

static aura_v t_drain(const aura_v* args, size_t nargs) {
    tls_session* s;
    size_t pending;
    uint8_t* buf;
    int got;
    aura_v out;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: drain expects (session)");
    pending = BIO_ctrl_pending(s->wbio);
    if (pending == 0)
        return g_host->make_bytes((const uint8_t*)"", 0);
    buf = (uint8_t*)malloc(pending);
    if (!buf)
        return errorf("aura-tls: out of memory");
    ERR_clear_error();
    got = BIO_read(s->wbio, buf, (int)pending);
    if (got < 0) {
        free(buf);
        return errorf("aura-tls: cannot read pending ciphertext");
    }
    out = g_host->make_bytes(buf, (size_t)got);
    free(buf);
    return out;
}

static aura_v t_handshake(const aura_v* args, size_t nargs) {
    tls_session* s;
    int r, err;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: handshake expects (session)");
    ERR_clear_error();
    r = SSL_do_handshake(s->ssl);
    if (r == 1)
        return g_host->make_int(0);
    err = SSL_get_error(s->ssl, r);
    if (err == SSL_ERROR_WANT_READ)
        return g_host->make_int(1);
    if (err == SSL_ERROR_WANT_WRITE)
        return g_host->make_int(2);
    return handshake_failure(s->ssl);
}

static aura_v t_read(const aura_v* args, size_t nargs) {
    tls_session* s;
    uint8_t buf[16384];
    int r, err;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: read expects (session)");
    ERR_clear_error();
    r = SSL_read(s->ssl, buf, (int)sizeof buf);
    if (r > 0)
        return g_host->make_bytes(buf, (size_t)r);
    err = SSL_get_error(s->ssl, r);
    if (err == SSL_ERROR_WANT_READ)
        return g_host->make_int(1);
    if (err == SSL_ERROR_WANT_WRITE)
        return g_host->make_int(2);
    if (err == SSL_ERROR_ZERO_RETURN || (err == SSL_ERROR_SYSCALL && r == 0))
        return g_host->make_int(0);
    return io_failure(s->ssl, "read");
}

static aura_v t_write(const aura_v* args, size_t nargs) {
    tls_session* s;
    aura_bytes_view bv;
    int r, err;
    if (nargs != 2 || !(s = session_arg(args[0])))
        return errorf("aura-tls: write expects (session bytes)");
    if (g_host->bytes_view(args[1], &bv) != 0)
        return errorf("aura-tls: write expects bytes or a string");
    if (bv.len > 16384)
        return errorf("aura-tls: write chunks larger than 16384 bytes in Aura");
    ERR_clear_error();
    r = SSL_write(s->ssl, bv.data, (int)bv.len);
    if (r > 0)
        return g_host->make_int(r);
    err = SSL_get_error(s->ssl, r);
    if (err == SSL_ERROR_WANT_READ)
        return g_host->make_int(-1);
    if (err == SSL_ERROR_WANT_WRITE)
        return g_host->make_int(-2);
    return io_failure(s->ssl, "write");
}

static aura_v t_shutdown(const aura_v* args, size_t nargs) {
    tls_session* s;
    int r;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: shutdown expects (session)");
    ERR_clear_error();
    r = SSL_shutdown(s->ssl);
    return g_host->make_int(r < 0 ? -1 : r);
}

static aura_v t_peer_verified(const aura_v* args, size_t nargs) {
    tls_session* s;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: peer_verified expects (session)");
    return g_host->make_int(SSL_get_verify_result(s->ssl) == X509_V_OK ? 1 : 0);
}

static aura_v t_verify_result(const aura_v* args, size_t nargs) {
    tls_session* s;
    const char* text;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: verify_result expects (session)");
    text = X509_verify_cert_error_string(SSL_get_verify_result(s->ssl));
    return g_host->make_string(text, strlen(text));
}

static aura_v t_version(const aura_v* args, size_t nargs) {
    tls_session* s;
    const char* text;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: version expects (session)");
    text = SSL_get_version(s->ssl);
    return g_host->make_string(text, strlen(text));
}

static aura_v t_cipher(const aura_v* args, size_t nargs) {
    tls_session* s;
    const char* text;
    if (nargs != 1 || !(s = session_arg(args[0])))
        return errorf("aura-tls: cipher expects (session)");
    text = SSL_get_cipher_name(s->ssl);
    if (!text)
        text = "";
    return g_host->make_string(text, strlen(text));
}

static aura_v t_error_string(const aura_v* args, size_t nargs) {
    char buf[512];
    (void)args;
    (void)nargs;
    openssl_error(buf, sizeof buf);
    return g_host->make_string(buf, strlen(buf));
}

static void publish(void (*reg)(const aura_prim_desc*), const char* name, const char* sig,
                    uint32_t effects, uint32_t flags, aura_v (*fn)(const aura_v*, size_t)) {
    aura_prim_desc d;
    d.name = name;
    d.sig = sig;
    d.effects = effects;
    d.flags = flags;
    d.fn = fn;
    reg(&d);
}

int aura_ext_init(const aura_host_api* host, void (*reg)(const aura_prim_desc*)) {
    if (!host || !reg ||
        host->size < offsetof(aura_host_api, handle_ptr) + sizeof(void*))
        return 1;
    g_host = host;
    publish(reg, "client", "(String Int String String String Int) -> Handle:aura-tls", 0, 0,
            t_client);
    publish(reg, "feed", "(Handle:aura-tls Opaque) -> Int", 0, 0, t_feed);
    publish(reg, "drain", "(Handle:aura-tls) -> Opaque", 0, 0, t_drain);
    publish(reg, "handshake", "(Handle:aura-tls) -> Int", 0, 0, t_handshake);
    publish(reg, "read", "(Handle:aura-tls) -> Opaque", 0, 0, t_read);
    publish(reg, "write", "(Handle:aura-tls Opaque) -> Int", 0, 0, t_write);
    publish(reg, "shutdown", "(Handle:aura-tls) -> Int", 0, 0, t_shutdown);
    publish(reg, "peer_verified", "(Handle:aura-tls) -> Int", 0, 0, t_peer_verified);
    publish(reg, "verify_result", "(Handle:aura-tls) -> String", 0, 0, t_verify_result);
    publish(reg, "version", "(Handle:aura-tls) -> String", 0, 0, t_version);
    publish(reg, "cipher", "(Handle:aura-tls) -> String", 0, 0, t_cipher);
    publish(reg, "error_string", "() -> String", 0, 0, t_error_string);
    return 0;
}
