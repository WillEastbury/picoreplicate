#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "picoreplicate.h"

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define PR_VERSION PICOREPLICATE_VERSION
#define PR_RECORD_HEADER_LEN PICOREPLICATE_RECORD_HEADER_BYTES
#define PR_RECORD_MAC_OFF PICOREPLICATE_RECORD_MAC_OFFSET
#define PR_RECORD_MAC_LEN PICOREPLICATE_RECORD_MAC_BYTES
#define PR_MAX_PAYLOAD PICOREPLICATE_MAX_PAYLOAD_BYTES
#define PR_MAX_INDEX_RECORDS 65536U
#define PR_HELLO_LEN 64U
#define PR_CHALLENGE_LEN 24U

enum run_mode {
    MODE_NONE = 0,
    MODE_APPEND,
    MODE_DUMP,
    MODE_SERVE,
    MODE_PULL
};

struct endpoint {
    char host[16];
    uint16_t port;
};

struct config {
    const char *log_path;
    uint64_t node_id;
    uint8_t key[PICOREPLICATE_KEY_BYTES];
    bool key_set;
    enum run_mode mode;
    struct endpoint endpoint;
    bool once;
    bool verbose;
    uint8_t append_payload[PR_MAX_PAYLOAD];
    size_t append_len;
};

#if !defined(PICOREPLICATE_TEST) && !defined(PICOREPLICATE_NO_MAIN)
static volatile sig_atomic_t keep_running = 1;

static void on_signal(int signum) {
    (void)signum;
    keep_running = 0;
}
#endif

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8U);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) | ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

static uint64_t read_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= ((uint64_t)p[i]) << (8U * i);
    }
    return v;
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8U) & 0xffU);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8U) & 0xffU);
    p[2] = (uint8_t)((v >> 16U) & 0xffU);
    p[3] = (uint8_t)((v >> 24U) & 0xffU);
}

static void write_le64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8U; ++i) {
        p[i] = (uint8_t)((v >> (8U * i)) & 0xffU);
    }
}

#if !defined(PICOREPLICATE_NO_MAIN) || defined(PICOREPLICATE_TEST)
static uint64_t now_millis(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}
#endif

static uint32_t crc32_bytes(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8U; ++bit) {
            const uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1U) ^ (0xedb88320U & mask);
        }
    }
    return ~crc;
}

uint32_t pr_crc32(const void *data, size_t len) {
    if (data == NULL && len != 0U) {
        return 0U;
    }
    return crc32_bytes((const uint8_t *)data, len);
}

struct sha256_ctx {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t buffer[64];
    size_t buffer_len;
};

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_init(struct sha256_ctx *ctx) {
    static const uint32_t initial[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    memcpy(ctx->state, initial, sizeof(initial));
    ctx->bit_len = 0;
    ctx->buffer_len = 0;
}

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t w[64];
    for (unsigned i = 0; i < 16U; ++i) {
        w[i] = ((uint32_t)block[i * 4U] << 24U) |
               ((uint32_t)block[i * 4U + 1U] << 16U) |
               ((uint32_t)block[i * 4U + 2U] << 8U) |
               (uint32_t)block[i * 4U + 3U];
    }
    for (unsigned i = 16U; i < 64U; ++i) {
        const uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        const uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (unsigned i = 0; i < 64U; ++i) {
        const uint32_t s1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t temp1 = h + s1 + ch + k[i] + w[i];
        const uint32_t s0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_update(struct sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->buffer[ctx->buffer_len++] = data[i];
        if (ctx->buffer_len == sizeof(ctx->buffer)) {
            sha256_transform(ctx, ctx->buffer);
            ctx->bit_len += 512U;
            ctx->buffer_len = 0;
        }
    }
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t out[32]) {
    ctx->bit_len += (uint64_t)ctx->buffer_len * 8U;
    ctx->buffer[ctx->buffer_len++] = 0x80U;
    if (ctx->buffer_len > 56U) {
        while (ctx->buffer_len < 64U) {
            ctx->buffer[ctx->buffer_len++] = 0;
        }
        sha256_transform(ctx, ctx->buffer);
        ctx->buffer_len = 0;
    }
    while (ctx->buffer_len < 56U) {
        ctx->buffer[ctx->buffer_len++] = 0;
    }
    for (int i = 7; i >= 0; --i) {
        ctx->buffer[ctx->buffer_len++] = (uint8_t)((ctx->bit_len >> ((unsigned)i * 8U)) & 0xffU);
    }
    sha256_transform(ctx, ctx->buffer);
    for (unsigned i = 0; i < 8U; ++i) {
        out[i * 4U] = (uint8_t)((ctx->state[i] >> 24U) & 0xffU);
        out[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16U) & 0xffU);
        out[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8U) & 0xffU);
        out[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xffU);
    }
}

static void hmac_sha256_parts(const uint8_t key[32],
                              const uint8_t *a, size_t a_len,
                              const uint8_t *b, size_t b_len,
                              const uint8_t *c, size_t c_len,
                              uint8_t out[32]) {
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    struct sha256_ctx ctx;

    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5c, sizeof(opad));
    for (size_t i = 0; i < 32U; ++i) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    sha256_init(&ctx);
    sha256_update(&ctx, ipad, sizeof(ipad));
    if (a_len != 0U) {
        sha256_update(&ctx, a, a_len);
    }
    if (b_len != 0U) {
        sha256_update(&ctx, b, b_len);
    }
    if (c_len != 0U) {
        sha256_update(&ctx, c, c_len);
    }
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, sizeof(opad));
    sha256_update(&ctx, inner, sizeof(inner));
    sha256_final(&ctx, out);
}

void pr_hmac_sha256(const uint8_t key[PICOREPLICATE_KEY_BYTES],
                    const void *data, size_t len,
                    uint8_t out[PICOREPLICATE_RECORD_MAC_BYTES]) {
    if (key == NULL || out == NULL || (data == NULL && len != 0U)) {
        return;
    }
    hmac_sha256_parts(key, (const uint8_t *)data, len, NULL, 0, NULL, 0, out);
}

static bool secure_eq32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < 32U; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static bool write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        const ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static int read_exact_or_eof(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        const ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return off == 0U ? 0 : -2;
        }
        off += (size_t)n;
    }
    return 1;
}

#if !defined(PICOREPLICATE_TEST) && !defined(PICOREPLICATE_NO_MAIN)
static bool parse_u64_arg(const char *s, uint64_t min, uint64_t max, uint64_t *out) {
    char *end = NULL;
    errno = 0;
    const unsigned base = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16U : 10U;
    const uint64_t v = strtoull(s, &end, (int)base);
    if (errno != 0 || end == s || *end != '\0' || v < min || v > max) {
        return false;
    }
    *out = v;
    return true;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static bool parse_hex_bytes(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len) {
    const size_t len = strlen(hex);
    if ((len % 2U) != 0U || (len / 2U) > out_cap) {
        return false;
    }
    for (size_t i = 0; i < len / 2U; ++i) {
        const int hi = hex_value(hex[i * 2U]);
        const int lo = hex_value(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4U) | lo);
    }
    *out_len = len / 2U;
    return true;
}

static bool parse_endpoint(const char *s, struct endpoint *ep) {
    const char *colon = strrchr(s, ':');
    if (colon == NULL || colon == s || colon[1] == '\0') {
        return false;
    }
    const size_t host_len = (size_t)(colon - s);
    if (host_len >= sizeof(ep->host)) {
        return false;
    }
    memcpy(ep->host, s, host_len);
    ep->host[host_len] = '\0';
    struct in_addr ignored;
    if (inet_pton(AF_INET, ep->host, &ignored) != 1) {
        return false;
    }
    uint64_t port = 0;
    if (!parse_u64_arg(colon + 1, 1U, 65535U, &port)) {
        return false;
    }
    ep->port = (uint16_t)port;
    return true;
}

static bool set_mode(struct config *cfg, enum run_mode mode) {
    if (cfg->mode != MODE_NONE) {
        return false;
    }
    cfg->mode = mode;
    return true;
}
#endif

static void record_mac(const uint8_t key[32], const uint8_t header[PR_RECORD_HEADER_LEN],
                       const uint8_t *payload, size_t payload_len, uint8_t out[32]) {
    uint8_t h[PR_RECORD_HEADER_LEN];
    memcpy(h, header, sizeof(h));
    memset(h + PR_RECORD_MAC_OFF, 0, PR_RECORD_MAC_LEN);
    hmac_sha256_parts(key, h, sizeof(h), payload, payload_len, NULL, 0, out);
}

static void build_record_header(const uint8_t key[32], uint64_t node_id, uint64_t seq,
                                uint64_t unix_ms, const uint8_t *payload, size_t payload_len,
                                uint8_t header[PR_RECORD_HEADER_LEN]) {
    memset(header, 0, PR_RECORD_HEADER_LEN);
    header[0] = 'P';
    header[1] = 'R';
    header[2] = 'L';
    header[3] = '1';
    write_le16(header + 4U, PR_VERSION);
    write_le16(header + 6U, PR_RECORD_HEADER_LEN);
    write_le64(header + 8U, node_id);
    write_le64(header + 16U, seq);
    write_le64(header + 24U, unix_ms);
    write_le32(header + 32U, (uint32_t)payload_len);
    write_le32(header + 36U, crc32_bytes(payload, payload_len));
    record_mac(key, header, payload, payload_len, header + PR_RECORD_MAC_OFF);
}

const char *pr_status_string(enum pr_status status) {
    switch (status) {
        case PR_OK:
            return "ok";
        case PR_ERR_INVALID:
            return "invalid input";
        case PR_ERR_AUTH:
            return "authentication failed";
        case PR_ERR_CRC:
            return "crc mismatch";
        case PR_ERR_DUPLICATE:
            return "duplicate record";
        case PR_ERR_LIMIT:
            return "limit exceeded";
        case PR_ERR_TRUNCATED:
            return "truncated input";
        case PR_ERR_IO:
            return "i/o error";
    }
    return "unknown error";
}

void pr_index_init(struct pr_index *index, struct pr_seen_record *entries, size_t capacity, uint64_t local_node_id) {
    if (index == NULL) {
        return;
    }
    index->entries = entries;
    index->count = 0;
    index->capacity = capacity;
    index->local_node_id = local_node_id;
    index->local_max_seq = 0;
}

bool pr_index_contains(const struct pr_index *index, uint64_t node_id, uint64_t seq) {
    if (index == NULL || index->entries == NULL) {
        return false;
    }
    for (size_t i = 0; i < index->count; ++i) {
        if (index->entries[i].node_id == node_id && index->entries[i].seq == seq) {
            return true;
        }
    }
    return false;
}

enum pr_status pr_index_add(struct pr_index *index, uint64_t node_id, uint64_t seq) {
    if (index == NULL || index->entries == NULL || node_id == 0U || seq == 0U) {
        return PR_ERR_INVALID;
    }
    if (pr_index_contains(index, node_id, seq)) {
        return PR_ERR_DUPLICATE;
    }
    if (index->count >= index->capacity) {
        return PR_ERR_LIMIT;
    }
    index->entries[index->count].node_id = node_id;
    index->entries[index->count].seq = seq;
    index->count++;
    if (node_id == index->local_node_id && seq > index->local_max_seq) {
        index->local_max_seq = seq;
    }
    return PR_OK;
}

uint64_t pr_index_next_seq(const struct pr_index *index) {
    if (index == NULL || index->local_max_seq == UINT64_MAX) {
        return 0;
    }
    return index->local_max_seq + 1U;
}

enum pr_status pr_record_parse(const uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                               struct pr_record_meta *meta) {
    if (header == NULL) {
        return PR_ERR_INVALID;
    }
    if (memcmp(header, "PRL1", 4U) != 0) {
        return PR_ERR_INVALID;
    }
    if (read_le16(header + 4U) != PR_VERSION || read_le16(header + 6U) != PR_RECORD_HEADER_LEN) {
        return PR_ERR_INVALID;
    }
    const uint64_t node_id = read_le64(header + 8U);
    const uint64_t seq = read_le64(header + 16U);
    const uint32_t flags = read_le32(header + 40U);
    if (node_id == 0U || seq == 0U || flags != 0U || read_le32(header + 44U) != 0U) {
        return PR_ERR_INVALID;
    }
    const uint32_t len = read_le32(header + 32U);
    if (len > PR_MAX_PAYLOAD) {
        return PR_ERR_LIMIT;
    }
    if (meta != NULL) {
        meta->node_id = node_id;
        meta->seq = seq;
        meta->unix_time_ms = read_le64(header + 24U);
        meta->payload_len = len;
        meta->payload_crc32 = read_le32(header + 36U);
        meta->flags = flags;
    }
    return PR_OK;
}

enum pr_status pr_record_build(const uint8_t key[PICOREPLICATE_KEY_BYTES],
                               uint64_t node_id,
                               uint64_t seq,
                               uint64_t unix_time_ms,
                               const void *payload,
                               size_t payload_len,
                               uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                               struct pr_record_meta *meta) {
    if (key == NULL || header == NULL || node_id == 0U || seq == 0U || (payload == NULL && payload_len != 0U)) {
        return PR_ERR_INVALID;
    }
    if (payload_len > PR_MAX_PAYLOAD) {
        return PR_ERR_LIMIT;
    }
    build_record_header(key, node_id, seq, unix_time_ms, (const uint8_t *)payload, payload_len, header);
    return pr_record_parse(header, meta);
}

enum pr_status pr_record_validate(const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                  const uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                                  const void *payload,
                                  size_t payload_len,
                                  struct pr_record_meta *meta) {
    uint8_t mac[PICOREPLICATE_RECORD_MAC_BYTES];
    struct pr_record_meta parsed;
    if (key == NULL || header == NULL || (payload == NULL && payload_len != 0U)) {
        return PR_ERR_INVALID;
    }
    enum pr_status status = pr_record_parse(header, &parsed);
    if (status != PR_OK) {
        return status;
    }
    if ((size_t)parsed.payload_len != payload_len) {
        return PR_ERR_TRUNCATED;
    }
    if (parsed.payload_crc32 != crc32_bytes((const uint8_t *)payload, payload_len)) {
        return PR_ERR_CRC;
    }
    record_mac(key, header, (const uint8_t *)payload, payload_len, mac);
    if (!secure_eq32(mac, header + PR_RECORD_MAC_OFF)) {
        return PR_ERR_AUTH;
    }
    if (meta != NULL) {
        *meta = parsed;
    }
    return PR_OK;
}

static bool parse_record_header(const uint8_t header[PR_RECORD_HEADER_LEN], size_t *payload_len, char *error, size_t error_len) {
    struct pr_record_meta meta;
    const enum pr_status status = pr_record_parse(header, &meta);
    if (status != PR_OK) {
        (void)snprintf(error, error_len, "%s", pr_status_string(status));
        return false;
    }
    *payload_len = (size_t)meta.payload_len;
    return true;
}

static bool validate_record(const uint8_t key[32], const uint8_t header[PR_RECORD_HEADER_LEN],
                            const uint8_t *payload, size_t payload_len, char *error, size_t error_len) {
    const enum pr_status status = pr_record_validate(key, header, payload, payload_len, NULL);
    if (status != PR_OK) {
        (void)snprintf(error, error_len, "%s", pr_status_string(status));
        return false;
    }
    return true;
}

static bool index_add_checked(struct pr_index *idx, uint64_t node_id, uint64_t seq, char *error, size_t error_len) {
    const enum pr_status status = pr_index_add(idx, node_id, seq);
    if (status == PR_OK) {
        return true;
    }
    if (status == PR_ERR_DUPLICATE) {
        (void)snprintf(error, error_len, "duplicate record node=%016" PRIx64 " seq=%" PRIu64, node_id, seq);
    } else {
        (void)snprintf(error, error_len, "%s", pr_status_string(status));
    }
    return false;
}

static bool scan_log(const struct config *cfg, struct pr_index *idx, char *error, size_t error_len) {
    uint8_t header[PR_RECORD_HEADER_LEN];
    uint8_t payload[PR_MAX_PAYLOAD];
    idx->count = 0;
    idx->local_max_seq = 0;

    const int fd = open(cfg->log_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return true;
        }
        (void)snprintf(error, error_len, "open %s: %s", cfg->log_path, strerror(errno));
        return false;
    }

    for (;;) {
        const int hr = read_exact_or_eof(fd, header, sizeof(header));
        if (hr == 0) {
            break;
        }
        if (hr < 0) {
            (void)snprintf(error, error_len, "truncated or unreadable header");
            (void)close(fd);
            return false;
        }
        size_t payload_len = 0;
        if (!parse_record_header(header, &payload_len, error, error_len)) {
            (void)close(fd);
            return false;
        }
        const int pr = read_exact_or_eof(fd, payload, payload_len);
        if (pr != 1) {
            (void)snprintf(error, error_len, "truncated payload");
            (void)close(fd);
            return false;
        }
        if (!validate_record(cfg->key, header, payload, payload_len, error, error_len)) {
            (void)close(fd);
            return false;
        }
        if (!index_add_checked(idx, read_le64(header + 8U), read_le64(header + 16U), error, error_len)) {
            (void)close(fd);
            return false;
        }
    }

    (void)close(fd);
    return true;
}

static bool append_raw_record(const char *log_path, const uint8_t header[PR_RECORD_HEADER_LEN],
                              const uint8_t *payload, size_t payload_len, char *error, size_t error_len) {
    const int fd = open(log_path, O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        (void)snprintf(error, error_len, "open %s: %s", log_path, strerror(errno));
        return false;
    }
    if (!write_all_fd(fd, header, PR_RECORD_HEADER_LEN) || !write_all_fd(fd, payload, payload_len)) {
        (void)snprintf(error, error_len, "write %s: %s", log_path, strerror(errno));
        (void)close(fd);
        return false;
    }
    if (fsync(fd) != 0) {
        (void)snprintf(error, error_len, "fsync %s: %s", log_path, strerror(errno));
        (void)close(fd);
        return false;
    }
    if (close(fd) != 0) {
        (void)snprintf(error, error_len, "close %s: %s", log_path, strerror(errno));
        return false;
    }
    return true;
}

#if !defined(PICOREPLICATE_NO_MAIN) || defined(PICOREPLICATE_TEST)
static bool append_local_record(const struct config *cfg, struct pr_index *idx, char *error, size_t error_len) {
    uint8_t header[PR_RECORD_HEADER_LEN];
    const uint64_t seq = pr_index_next_seq(idx);
    if (seq == 0U) {
        (void)snprintf(error, error_len, "local sequence exhausted");
        return false;
    }
    build_record_header(cfg->key, cfg->node_id, seq, now_millis(), cfg->append_payload, cfg->append_len, header);
    if (!append_raw_record(cfg->log_path, header, cfg->append_payload, cfg->append_len, error, error_len)) {
        return false;
    }
    return index_add_checked(idx, cfg->node_id, seq, error, error_len);
}
#endif

static bool import_record(const struct config *cfg, struct pr_index *idx,
                          const uint8_t header[PR_RECORD_HEADER_LEN], const uint8_t *payload,
                          size_t payload_len, bool *imported, char *error, size_t error_len) {
    const uint64_t node_id = read_le64(header + 8U);
    const uint64_t seq = read_le64(header + 16U);
    *imported = false;
    if (!validate_record(cfg->key, header, payload, payload_len, error, error_len)) {
        return false;
    }
    if (pr_index_contains(idx, node_id, seq)) {
        return true;
    }
    if (!append_raw_record(cfg->log_path, header, payload, payload_len, error, error_len)) {
        return false;
    }
    if (!index_add_checked(idx, node_id, seq, error, error_len)) {
        return false;
    }
    *imported = true;
    return true;
}

enum pr_status pr_log_scan_path(const char *log_path,
                                const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                struct pr_index *index) {
    char error[160];
    struct config cfg;
    if (log_path == NULL || key == NULL || index == NULL || index->entries == NULL || index->local_node_id == 0U) {
        return PR_ERR_INVALID;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.log_path = log_path;
    cfg.node_id = index->local_node_id;
    memcpy(cfg.key, key, PICOREPLICATE_KEY_BYTES);
    return scan_log(&cfg, index, error, sizeof(error)) ? PR_OK : PR_ERR_INVALID;
}

enum pr_status pr_log_append_path(const char *log_path,
                                  const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                  struct pr_index *index,
                                  const void *payload,
                                  size_t payload_len,
                                  uint64_t unix_time_ms,
                                  struct pr_record_meta *meta) {
    uint8_t header[PR_RECORD_HEADER_LEN];
    const uint64_t seq = pr_index_next_seq(index);
    char error[160];
    if (log_path == NULL || key == NULL || index == NULL || index->local_node_id == 0U ||
        (payload == NULL && payload_len != 0U)) {
        return PR_ERR_INVALID;
    }
    if (seq == 0U) {
        return PR_ERR_LIMIT;
    }
    enum pr_status status = pr_record_build(key, index->local_node_id, seq, unix_time_ms,
                                            payload, payload_len, header, meta);
    if (status != PR_OK) {
        return status;
    }
    if (!append_raw_record(log_path, header, (const uint8_t *)payload, payload_len, error, sizeof(error))) {
        return PR_ERR_IO;
    }
    return pr_index_add(index, index->local_node_id, seq);
}

enum pr_status pr_log_import_path(const char *log_path,
                                  const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                  struct pr_index *index,
                                  const uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                                  const void *payload,
                                  size_t payload_len,
                                  bool *imported,
                                  struct pr_record_meta *meta) {
    struct config cfg;
    char error[160];
    if (imported != NULL) {
        *imported = false;
    }
    if (log_path == NULL || key == NULL || index == NULL || index->local_node_id == 0U ||
        header == NULL || (payload == NULL && payload_len != 0U)) {
        return PR_ERR_INVALID;
    }
    enum pr_status status = pr_record_validate(key, header, payload, payload_len, meta);
    if (status != PR_OK) {
        return status;
    }
    if (pr_index_contains(index, read_le64(header + 8U), read_le64(header + 16U))) {
        return PR_OK;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.log_path = log_path;
    cfg.node_id = index->local_node_id;
    memcpy(cfg.key, key, PICOREPLICATE_KEY_BYTES);
    bool did_import = false;
    if (!import_record(&cfg, index, header, (const uint8_t *)payload, payload_len, &did_import, error, sizeof(error))) {
        return PR_ERR_IO;
    }
    if (imported != NULL) {
        *imported = did_import;
    }
    return PR_OK;
}

static bool repl_policy_valid(enum pr_repl_policy policy) {
    return policy == PR_REPL_FIRE_AND_FORGET ||
           policy == PR_REPL_ACK_ALL ||
           policy == PR_REPL_COMMIT_ALL ||
           policy == PR_REPL_ACK_ZONE ||
           policy == PR_REPL_COMMIT_ZONE;
}

const char *pr_repl_policy_string(enum pr_repl_policy policy) {
    switch (policy) {
        case PR_REPL_FIRE_AND_FORGET:
            return "fire-and-forget";
        case PR_REPL_ACK_ALL:
            return "ack-all";
        case PR_REPL_COMMIT_ALL:
            return "commit-all";
        case PR_REPL_ACK_ZONE:
            return "ack-zone";
        case PR_REPL_COMMIT_ZONE:
            return "commit-zone";
    }
    return "unknown";
}

const char *pr_wait_result_string(enum pr_wait_result result) {
    switch (result) {
        case PR_WAIT_PENDING:
            return "pending";
        case PR_WAIT_SATISFIED:
            return "satisfied";
        case PR_WAIT_FAILED:
            return "failed";
    }
    return "unknown";
}

bool pr_zone_valid(const char *zone) {
    if (zone == NULL || zone[0] == '\0') {
        return false;
    }
    for (size_t i = 0; i < PICOREPLICATE_ZONE_BYTES; ++i) {
        const char c = zone[i];
        if (c == '\0') {
            return true;
        }
        const bool digit = c >= '0' && c <= '9';
        const bool upper = c >= 'A' && c <= 'Z';
        const bool lower = c >= 'a' && c <= 'z';
        if (!digit && !upper && !lower) {
            return false;
        }
    }
    return false;
}

static bool target_has_node(const struct pr_repl_target *targets, size_t target_count, uint64_t node_id) {
    for (size_t i = 0; i < target_count; ++i) {
        if (targets[i].node_id == node_id) {
            return true;
        }
    }
    return false;
}

enum pr_status pr_repl_init_targets(struct pr_repl_target *targets,
                                    const struct pr_repl_peer *peers,
                                    size_t target_count,
                                    enum pr_repl_policy forward_policy) {
    if ((targets == NULL && target_count != 0U) || (peers == NULL && target_count != 0U) ||
        !repl_policy_valid(forward_policy)) {
        return PR_ERR_INVALID;
    }
    for (size_t i = 0; i < target_count; ++i) {
        if (peers[i].node_id == 0U || !pr_zone_valid(peers[i].zone)) {
            return PR_ERR_INVALID;
        }
        for (size_t j = 0; j < i; ++j) {
            if (peers[j].node_id == peers[i].node_id) {
                return PR_ERR_DUPLICATE;
            }
        }
    }
    for (size_t i = 0; i < target_count; ++i) {
        targets[i].node_id = peers[i].node_id;
        memset(targets[i].zone, 0, sizeof(targets[i].zone));
        (void)snprintf(targets[i].zone, sizeof(targets[i].zone), "%s", peers[i].zone);
        targets[i].state = PR_TARGET_PENDING;
        targets[i].forward_policy = forward_policy;
    }
    return PR_OK;
}

enum pr_status pr_repl_set_forward_policy(struct pr_repl_target *targets,
                                          size_t target_count,
                                          uint64_t node_id,
                                          enum pr_repl_policy forward_policy) {
    if ((targets == NULL && target_count != 0U) || node_id == 0U || !repl_policy_valid(forward_policy)) {
        return PR_ERR_INVALID;
    }
    for (size_t i = 0; i < target_count; ++i) {
        if (targets[i].node_id == node_id) {
            targets[i].forward_policy = forward_policy;
            return PR_OK;
        }
    }
    return PR_ERR_INVALID;
}

enum pr_status pr_repl_mark(struct pr_repl_target *targets,
                            size_t target_count,
                            uint64_t node_id,
                            enum pr_target_state state) {
    if ((targets == NULL && target_count != 0U) || node_id == 0U ||
        (state != PR_TARGET_ACKED && state != PR_TARGET_COMMITTED && state != PR_TARGET_FAILED)) {
        return PR_ERR_INVALID;
    }
    for (size_t i = 0; i < target_count; ++i) {
        if (targets[i].node_id == node_id) {
            if (targets[i].state == PR_TARGET_FAILED || targets[i].state == PR_TARGET_COMMITTED) {
                return targets[i].state == state ? PR_OK : PR_ERR_INVALID;
            }
            targets[i].state = state;
            return PR_OK;
        }
    }
    return PR_ERR_INVALID;
}

static bool target_satisfies(const struct pr_repl_target *target, bool require_commit) {
    if (target->state == PR_TARGET_COMMITTED) {
        return true;
    }
    return !require_commit && target->state == PR_TARGET_ACKED;
}

static enum pr_wait_result eval_all(const struct pr_repl_target *targets, size_t target_count, bool require_commit) {
    bool waiting = false;
    for (size_t i = 0; i < target_count; ++i) {
        if (targets[i].state == PR_TARGET_FAILED) {
            return PR_WAIT_FAILED;
        }
        if (!target_satisfies(&targets[i], require_commit)) {
            waiting = true;
        }
    }
    return waiting ? PR_WAIT_PENDING : PR_WAIT_SATISFIED;
}

static enum pr_wait_result eval_zones(const struct pr_repl_target *targets, size_t target_count,
                                      bool require_commit, size_t *zone_count) {
    enum pr_wait_result result = PR_WAIT_SATISFIED;
    *zone_count = 0;
    for (size_t i = 0; i < target_count; ++i) {
        bool first = true;
        for (size_t j = 0; j < i; ++j) {
            if (strncmp(targets[i].zone, targets[j].zone, PICOREPLICATE_ZONE_BYTES) == 0) {
                first = false;
                break;
            }
        }
        if (!first) {
            continue;
        }

        size_t total = 0;
        size_t good = 0;
        size_t failed = 0;
        for (size_t j = 0; j < target_count; ++j) {
            if (strncmp(targets[i].zone, targets[j].zone, PICOREPLICATE_ZONE_BYTES) != 0) {
                continue;
            }
            total++;
            if (target_satisfies(&targets[j], require_commit)) {
                good++;
            } else if (targets[j].state == PR_TARGET_FAILED) {
                failed++;
            }
        }

        (*zone_count)++;
        const size_t needed = (total / 2U) + 1U;
        if (good >= needed) {
            continue;
        }
        if ((total - failed) < needed) {
            return PR_WAIT_FAILED;
        }
        result = PR_WAIT_PENDING;
    }
    return result;
}

enum pr_wait_result pr_repl_eval(const struct pr_repl_target *targets,
                                 size_t target_count,
                                 enum pr_repl_policy policy,
                                 struct pr_repl_view *view) {
    if (view != NULL) {
        memset(view, 0, sizeof(*view));
        view->target_count = target_count;
    }
    if (!repl_policy_valid(policy) || (targets == NULL && target_count != 0U)) {
        return PR_WAIT_FAILED;
    }
    if (policy == PR_REPL_FIRE_AND_FORGET || target_count == 0U) {
        return PR_WAIT_SATISFIED;
    }

    size_t zone_count = 0;
    if (view != NULL) {
        for (size_t i = 0; i < target_count; ++i) {
            if (targets[i].node_id == 0U || !pr_zone_valid(targets[i].zone) ||
                target_has_node(targets + i + 1U, target_count - i - 1U, targets[i].node_id)) {
                return PR_WAIT_FAILED;
            }
            if (targets[i].state == PR_TARGET_ACKED || targets[i].state == PR_TARGET_COMMITTED) {
                view->acked_count++;
            }
            if (targets[i].state == PR_TARGET_COMMITTED) {
                view->committed_count++;
            }
            if (targets[i].state == PR_TARGET_FAILED) {
                view->failed_count++;
            }
        }
    } else {
        for (size_t i = 0; i < target_count; ++i) {
            if (targets[i].node_id == 0U || !pr_zone_valid(targets[i].zone) ||
                target_has_node(targets + i + 1U, target_count - i - 1U, targets[i].node_id)) {
                return PR_WAIT_FAILED;
            }
        }
    }

    enum pr_wait_result result = PR_WAIT_FAILED;
    if (policy == PR_REPL_ACK_ALL) {
        result = eval_all(targets, target_count, false);
    } else if (policy == PR_REPL_COMMIT_ALL) {
        result = eval_all(targets, target_count, true);
    } else if (policy == PR_REPL_ACK_ZONE) {
        result = eval_zones(targets, target_count, false, &zone_count);
    } else if (policy == PR_REPL_COMMIT_ZONE) {
        result = eval_zones(targets, target_count, true, &zone_count);
    }
    if (view != NULL) {
        view->zone_count = zone_count;
    }
    return result;
}

#if !defined(PICOREPLICATE_TEST) && !defined(PICOREPLICATE_NO_MAIN)
static bool dump_log(const struct config *cfg, char *error, size_t error_len) {
    uint8_t header[PR_RECORD_HEADER_LEN];
    uint8_t payload[PR_MAX_PAYLOAD];
    const int fd = open(cfg->log_path, O_RDONLY | O_CLOEXEC);
    uint64_t offset = 0;
    if (fd < 0) {
        if (errno == ENOENT) {
            return true;
        }
        (void)snprintf(error, error_len, "open %s: %s", cfg->log_path, strerror(errno));
        return false;
    }
    for (;;) {
        const int hr = read_exact_or_eof(fd, header, sizeof(header));
        if (hr == 0) {
            break;
        }
        if (hr < 0) {
            (void)snprintf(error, error_len, "truncated or unreadable header");
            (void)close(fd);
            return false;
        }
        size_t payload_len = 0;
        if (!parse_record_header(header, &payload_len, error, error_len)) {
            (void)close(fd);
            return false;
        }
        if (read_exact_or_eof(fd, payload, payload_len) != 1) {
            (void)snprintf(error, error_len, "truncated payload");
            (void)close(fd);
            return false;
        }
        if (!validate_record(cfg->key, header, payload, payload_len, error, error_len)) {
            (void)close(fd);
            return false;
        }
        (void)printf("offset=%" PRIu64 " node=%016" PRIx64 " seq=%" PRIu64 " time_ms=%" PRIu64 " len=%zu crc=%08" PRIx32 "\n",
                     offset,
                     read_le64(header + 8U),
                     read_le64(header + 16U),
                     read_le64(header + 24U),
                     payload_len,
                     read_le32(header + 36U));
        offset += PR_RECORD_HEADER_LEN + payload_len;
    }
    (void)close(fd);
    return true;
}

static bool fill_random(uint8_t *out, size_t len) {
    const int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    const int ok = read_exact_or_eof(fd, out, len);
    (void)close(fd);
    return ok == 1;
}

static void hello_mac(const uint8_t key[32], const char *label, const uint8_t server_nonce[16],
                      const uint8_t client_nonce[16], uint64_t node_id, uint8_t out[32]) {
    uint8_t body[64];
    const size_t label_len = strlen(label);
    assert(label_len <= 24U);
    memset(body, 0, sizeof(body));
    memcpy(body, label, label_len);
    memcpy(body + 24U, server_nonce, 16U);
    memcpy(body + 40U, client_nonce, 16U);
    write_le64(body + 56U, node_id);
    hmac_sha256_parts(key, body, sizeof(body), NULL, 0, NULL, 0, out);
}

static void build_challenge(const uint8_t server_nonce[16], uint8_t out[PR_CHALLENGE_LEN]) {
    memset(out, 0, PR_CHALLENGE_LEN);
    out[0] = 'P';
    out[1] = 'R';
    out[2] = 'C';
    out[3] = '1';
    write_le16(out + 4U, PR_VERSION);
    write_le16(out + 6U, PR_CHALLENGE_LEN);
    memcpy(out + 8U, server_nonce, 16U);
}

static bool parse_challenge(const uint8_t in[PR_CHALLENGE_LEN], uint8_t server_nonce[16]) {
    if (memcmp(in, "PRC1", 4U) != 0 || read_le16(in + 4U) != PR_VERSION || read_le16(in + 6U) != PR_CHALLENGE_LEN) {
        return false;
    }
    memcpy(server_nonce, in + 8U, 16U);
    return true;
}

static void build_hello(const uint8_t key[32], const char *label, uint64_t node_id,
                        const uint8_t server_nonce[16], const uint8_t hello_nonce[16],
                        const uint8_t client_nonce[16], uint8_t out[PR_HELLO_LEN]) {
    memset(out, 0, PR_HELLO_LEN);
    out[0] = 'P';
    out[1] = 'R';
    out[2] = 'H';
    out[3] = '1';
    write_le16(out + 4U, PR_VERSION);
    write_le16(out + 6U, PR_HELLO_LEN);
    write_le64(out + 8U, node_id);
    memcpy(out + 16U, hello_nonce, 16U);
    hello_mac(key, label, server_nonce, client_nonce, node_id, out + 32U);
}

static bool parse_hello(const uint8_t key[32], const char *label, const uint8_t server_nonce[16],
                        const uint8_t client_nonce[16], const uint8_t in[PR_HELLO_LEN],
                        uint64_t *peer_node_id, uint8_t hello_nonce[16]) {
    uint8_t expected[32];
    if (memcmp(in, "PRH1", 4U) != 0 || read_le16(in + 4U) != PR_VERSION || read_le16(in + 6U) != PR_HELLO_LEN) {
        return false;
    }
    *peer_node_id = read_le64(in + 8U);
    if (*peer_node_id == 0U) {
        return false;
    }
    memcpy(hello_nonce, in + 16U, 16U);
    hello_mac(key, label, server_nonce, client_nonce, *peer_node_id, expected);
    return secure_eq32(expected, in + 32U);
}

static bool server_handshake(int fd, const struct config *cfg, char *error, size_t error_len) {
    uint8_t server_nonce[16];
    uint8_t client_nonce[16];
    uint8_t challenge[PR_CHALLENGE_LEN];
    uint8_t hello[PR_HELLO_LEN];
    uint64_t peer_node_id = 0;
    if (!fill_random(server_nonce, sizeof(server_nonce))) {
        (void)snprintf(error, error_len, "random source unavailable");
        return false;
    }
    build_challenge(server_nonce, challenge);
    if (!write_all_fd(fd, challenge, sizeof(challenge))) {
        (void)snprintf(error, error_len, "write challenge failed");
        return false;
    }
    if (read_exact_or_eof(fd, hello, sizeof(hello)) != 1) {
        (void)snprintf(error, error_len, "read client hello failed");
        return false;
    }
    if (!parse_hello(cfg->key, "picorep-client-v1", server_nonce, hello + 16U, hello, &peer_node_id, client_nonce)) {
        (void)snprintf(error, error_len, "client authentication failed");
        return false;
    }
    if (peer_node_id == cfg->node_id) {
        (void)snprintf(error, error_len, "peer used local node id");
        return false;
    }
    build_hello(cfg->key, "picorep-server-v1", cfg->node_id, server_nonce, server_nonce, client_nonce, hello);
    if (!write_all_fd(fd, hello, sizeof(hello))) {
        (void)snprintf(error, error_len, "write server hello failed");
        return false;
    }
    return true;
}

static bool client_handshake(int fd, const struct config *cfg, char *error, size_t error_len) {
    uint8_t server_nonce[16];
    uint8_t client_nonce[16];
    uint8_t challenge[PR_CHALLENGE_LEN];
    uint8_t hello[PR_HELLO_LEN];
    uint8_t hello_nonce[16];
    uint64_t peer_node_id = 0;
    if (read_exact_or_eof(fd, challenge, sizeof(challenge)) != 1 || !parse_challenge(challenge, server_nonce)) {
        (void)snprintf(error, error_len, "bad server challenge");
        return false;
    }
    if (!fill_random(client_nonce, sizeof(client_nonce))) {
        (void)snprintf(error, error_len, "random source unavailable");
        return false;
    }
    build_hello(cfg->key, "picorep-client-v1", cfg->node_id, server_nonce, client_nonce, client_nonce, hello);
    if (!write_all_fd(fd, hello, sizeof(hello))) {
        (void)snprintf(error, error_len, "write client hello failed");
        return false;
    }
    if (read_exact_or_eof(fd, hello, sizeof(hello)) != 1 ||
        !parse_hello(cfg->key, "picorep-server-v1", server_nonce, client_nonce, hello, &peer_node_id, hello_nonce)) {
        (void)snprintf(error, error_len, "server authentication failed");
        return false;
    }
    if (memcmp(hello_nonce, server_nonce, 16U) != 0 || peer_node_id == cfg->node_id) {
        (void)snprintf(error, error_len, "invalid server identity");
        return false;
    }
    return true;
}

static bool stream_log(int fd, const struct config *cfg, char *error, size_t error_len) {
    uint8_t header[PR_RECORD_HEADER_LEN];
    uint8_t payload[PR_MAX_PAYLOAD];
    const int log_fd = open(cfg->log_path, O_RDONLY | O_CLOEXEC);
    if (log_fd < 0) {
        if (errno == ENOENT) {
            return true;
        }
        (void)snprintf(error, error_len, "open %s: %s", cfg->log_path, strerror(errno));
        return false;
    }
    for (;;) {
        const int hr = read_exact_or_eof(log_fd, header, sizeof(header));
        if (hr == 0) {
            break;
        }
        if (hr < 0) {
            (void)snprintf(error, error_len, "truncated or unreadable header");
            (void)close(log_fd);
            return false;
        }
        size_t payload_len = 0;
        if (!parse_record_header(header, &payload_len, error, error_len)) {
            (void)close(log_fd);
            return false;
        }
        if (read_exact_or_eof(log_fd, payload, payload_len) != 1) {
            (void)snprintf(error, error_len, "truncated payload");
            (void)close(log_fd);
            return false;
        }
        if (!validate_record(cfg->key, header, payload, payload_len, error, error_len)) {
            (void)close(log_fd);
            return false;
        }
        if (!write_all_fd(fd, header, sizeof(header)) || !write_all_fd(fd, payload, payload_len)) {
            (void)snprintf(error, error_len, "stream write failed");
            (void)close(log_fd);
            return false;
        }
    }
    (void)close(log_fd);
    return true;
}

static bool receive_stream(int fd, const struct config *cfg, struct pr_index *idx, size_t *imported_count, char *error, size_t error_len) {
    uint8_t header[PR_RECORD_HEADER_LEN];
    uint8_t payload[PR_MAX_PAYLOAD];
    *imported_count = 0;
    for (;;) {
        const int hr = read_exact_or_eof(fd, header, sizeof(header));
        if (hr == 0) {
            return true;
        }
        if (hr < 0) {
            (void)snprintf(error, error_len, "truncated stream header");
            return false;
        }
        size_t payload_len = 0;
        if (!parse_record_header(header, &payload_len, error, error_len)) {
            return false;
        }
        if (read_exact_or_eof(fd, payload, payload_len) != 1) {
            (void)snprintf(error, error_len, "truncated stream payload");
            return false;
        }
        bool imported = false;
        if (!import_record(cfg, idx, header, payload, payload_len, &imported, error, error_len)) {
            return false;
        }
        if (imported) {
            (*imported_count)++;
        }
    }
}

static bool sockaddr_from_endpoint(const struct endpoint *ep, struct sockaddr_in *addr) {
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(ep->port);
    return inet_pton(AF_INET, ep->host, &addr->sin_addr) == 1;
}

static int run_server(const struct config *cfg) {
    char error[160];
    struct sockaddr_in addr;
    if (!sockaddr_from_endpoint(&cfg->endpoint, &addr)) {
        (void)fprintf(stderr, "picoreplicate: invalid listen address\n");
        return 1;
    }
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    const int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        (void)close(fd);
        return 1;
    }
    if (listen(fd, 4) != 0) {
        perror("listen");
        (void)close(fd);
        return 1;
    }
    (void)fprintf(stderr, "picoreplicate: listening on %s:%" PRIu16 "\n", cfg->endpoint.host, cfg->endpoint.port);
    while (keep_running) {
        const int cfd = accept(fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("accept");
            (void)close(fd);
            return 1;
        }
        if (!server_handshake(cfd, cfg, error, sizeof(error)) || !stream_log(cfd, cfg, error, sizeof(error))) {
            (void)fprintf(stderr, "picoreplicate: rejected peer: %s\n", error);
        }
        (void)close(cfd);
        if (cfg->once) {
            break;
        }
    }
    (void)close(fd);
    return 0;
}

static int run_client(const struct config *cfg, struct pr_index *idx) {
    char error[160];
    struct sockaddr_in addr;
    if (!sockaddr_from_endpoint(&cfg->endpoint, &addr)) {
        (void)fprintf(stderr, "picoreplicate: invalid connect address\n");
        return 1;
    }
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        (void)close(fd);
        return 1;
    }
    if (!client_handshake(fd, cfg, error, sizeof(error))) {
        (void)fprintf(stderr, "picoreplicate: %s\n", error);
        (void)close(fd);
        return 1;
    }
    size_t imported = 0;
    if (!receive_stream(fd, cfg, idx, &imported, error, sizeof(error))) {
        (void)fprintf(stderr, "picoreplicate: %s\n", error);
        (void)close(fd);
        return 1;
    }
    (void)close(fd);
    (void)fprintf(stderr, "picoreplicate: imported %zu record(s)\n", imported);
    return 0;
}

static void usage(FILE *stream, const char *argv0) {
    (void)fprintf(stream,
                  "usage: %s --log PATH --node-id ID --key HEX64 MODE\n"
                  "\n"
                  "modes:\n"
                  "      --append-text TEXT       append one UTF-8/text payload\n"
                  "      --append-hex HEX         append one binary payload encoded as hex\n"
                  "      --dump                   validate and print record summaries\n"
                  "      --listen IPv4:PORT       serve authenticated record stream\n"
                  "      --connect IPv4:PORT      pull and merge authenticated records\n"
                  "\n"
                  "options:\n"
                  "      --once                   accept one peer then exit (listen mode)\n"
                  "  -v, --verbose                print startup state\n"
                  "  -h, --help                   show this help\n",
                  argv0);
}

static bool parse_args(int argc, char **argv, struct config *cfg, char *error, size_t error_len) {
    memset(cfg, 0, sizeof(*cfg));
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--log") == 0 && i + 1 < argc) {
            cfg->log_path = argv[++i];
        } else if (strcmp(arg, "--node-id") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], 1U, UINT64_MAX, &cfg->node_id)) {
                (void)snprintf(error, error_len, "invalid --node-id");
                return false;
            }
        } else if (strcmp(arg, "--key") == 0 && i + 1 < argc) {
            size_t key_len = 0;
            if (!parse_hex_bytes(argv[++i], cfg->key, sizeof(cfg->key), &key_len) || key_len != sizeof(cfg->key)) {
                (void)snprintf(error, error_len, "invalid --key, expected 64 hex characters");
                return false;
            }
            cfg->key_set = true;
        } else if (strcmp(arg, "--append-text") == 0 && i + 1 < argc) {
            const char *text = argv[++i];
            const size_t len = strlen(text);
            if (!set_mode(cfg, MODE_APPEND) || len > PR_MAX_PAYLOAD) {
                (void)snprintf(error, error_len, "invalid --append-text");
                return false;
            }
            memcpy(cfg->append_payload, text, len);
            cfg->append_len = len;
        } else if (strcmp(arg, "--append-hex") == 0 && i + 1 < argc) {
            if (!set_mode(cfg, MODE_APPEND) ||
                !parse_hex_bytes(argv[++i], cfg->append_payload, sizeof(cfg->append_payload), &cfg->append_len)) {
                (void)snprintf(error, error_len, "invalid --append-hex");
                return false;
            }
        } else if (strcmp(arg, "--dump") == 0) {
            if (!set_mode(cfg, MODE_DUMP)) {
                (void)snprintf(error, error_len, "only one mode may be selected");
                return false;
            }
        } else if (strcmp(arg, "--listen") == 0 && i + 1 < argc) {
            if (!set_mode(cfg, MODE_SERVE) || !parse_endpoint(argv[++i], &cfg->endpoint)) {
                (void)snprintf(error, error_len, "invalid --listen endpoint");
                return false;
            }
        } else if (strcmp(arg, "--connect") == 0 && i + 1 < argc) {
            if (!set_mode(cfg, MODE_PULL) || !parse_endpoint(argv[++i], &cfg->endpoint)) {
                (void)snprintf(error, error_len, "invalid --connect endpoint");
                return false;
            }
        } else if (strcmp(arg, "--once") == 0) {
            cfg->once = true;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cfg->verbose = true;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout, argv[0]);
            exit(0);
        } else {
            (void)snprintf(error, error_len, "unknown or incomplete argument: %s", arg);
            return false;
        }
    }
    if (cfg->log_path == NULL || cfg->node_id == 0U || !cfg->key_set || cfg->mode == MODE_NONE) {
        (void)snprintf(error, error_len, "missing required --log, --node-id, --key, or mode");
        return false;
    }
    if (cfg->once && cfg->mode != MODE_SERVE) {
        (void)snprintf(error, error_len, "--once is only valid with --listen");
        return false;
    }
    return true;
}

int main(int argc, char **argv) {
    struct config cfg;
    struct pr_seen_record entries[PR_MAX_INDEX_RECORDS];
    struct pr_index idx;
    char error[160];
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (!parse_args(argc, argv, &cfg, error, sizeof(error))) {
        (void)fprintf(stderr, "picoreplicate: %s\n", error);
        usage(stderr, argv[0]);
        return 2;
    }
    pr_index_init(&idx, entries, PR_MAX_INDEX_RECORDS, cfg.node_id);
    if (!scan_log(&cfg, &idx, error, sizeof(error))) {
        (void)fprintf(stderr, "picoreplicate: refusing log: %s\n", error);
        return 1;
    }
    if (cfg.verbose) {
        (void)fprintf(stderr, "picoreplicate: log=%s node=%016" PRIx64 " records=%zu local_seq=%" PRIu64 "\n",
                      cfg.log_path, cfg.node_id, idx.count, idx.local_max_seq);
    }
    if (cfg.mode == MODE_APPEND) {
        if (!append_local_record(&cfg, &idx, error, sizeof(error))) {
            (void)fprintf(stderr, "picoreplicate: %s\n", error);
            return 1;
        }
        (void)fprintf(stderr, "picoreplicate: appended node=%016" PRIx64 " seq=%" PRIu64 " len=%zu\n",
                      cfg.node_id, idx.local_max_seq, cfg.append_len);
        return 0;
    }
    if (cfg.mode == MODE_DUMP) {
        if (!dump_log(&cfg, error, sizeof(error))) {
            (void)fprintf(stderr, "picoreplicate: %s\n", error);
            return 1;
        }
        return 0;
    }
    if (cfg.mode == MODE_SERVE) {
        return run_server(&cfg);
    }
    if (cfg.mode == MODE_PULL) {
        return run_client(&cfg, &idx);
    }
    return 2;
}
#endif

#ifdef PICOREPLICATE_TEST
static void expect_true(bool cond, const char *message) {
    if (!cond) {
        (void)fprintf(stderr, "test failed: %s\n", message);
        exit(1);
    }
}

static void test_crypto(void) {
    static const uint8_t expected_hmac[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
    };
    uint8_t key[32];
    uint8_t mac[32];
    memset(key, 0, sizeof(key));
    memset(key, 0x0b, 20U);
    hmac_sha256_parts(key, (const uint8_t *)"Hi There", 8U, NULL, 0, NULL, 0, mac);
    expect_true(secure_eq32(mac, expected_hmac), "hmac sha256 rfc4231 vector");
    expect_true(crc32_bytes((const uint8_t *)"123456789", 9U) == 0xcbf43926U, "crc32 vector");
}

static void make_temp_path(char out[64]) {
    char tmpl[] = "/tmp/picoreplicate-test-XXXXXX";
    const int fd = mkstemp(tmpl);
    expect_true(fd >= 0, "mkstemp");
    (void)close(fd);
    (void)unlink(tmpl);
    (void)snprintf(out, 64, "%s", tmpl);
}

static void read_first_raw(const char *path, uint8_t header[PR_RECORD_HEADER_LEN], uint8_t *payload, size_t *payload_len) {
    char error[160];
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    expect_true(fd >= 0, "open first raw");
    expect_true(read_exact_or_eof(fd, header, PR_RECORD_HEADER_LEN) == 1, "read first header");
    expect_true(parse_record_header(header, payload_len, error, sizeof(error)), "parse first header");
    expect_true(read_exact_or_eof(fd, payload, *payload_len) == 1, "read first payload");
    (void)close(fd);
}

static void test_log_roundtrip(void) {
    char path[64];
    char error[160];
    struct config cfg;
    struct pr_seen_record entries[PR_MAX_INDEX_RECORDS];
    struct pr_index idx;
    uint8_t header[PR_RECORD_HEADER_LEN];
    uint8_t payload[PR_MAX_PAYLOAD];
    size_t payload_len = 0;
    bool imported = true;

    make_temp_path(path);
    memset(&cfg, 0, sizeof(cfg));
    cfg.log_path = path;
    cfg.node_id = 0x1001U;
    memset(cfg.key, 0xa5, sizeof(cfg.key));
    cfg.key_set = true;
    pr_index_init(&idx, entries, PR_MAX_INDEX_RECORDS, cfg.node_id);

    expect_true(scan_log(&cfg, &idx, error, sizeof(error)), "scan empty");
    memcpy(cfg.append_payload, "alpha", 5U);
    cfg.append_len = 5U;
    expect_true(append_local_record(&cfg, &idx, error, sizeof(error)), "append alpha");
    memcpy(cfg.append_payload, "beta", 4U);
    cfg.append_len = 4U;
    expect_true(append_local_record(&cfg, &idx, error, sizeof(error)), "append beta");
    expect_true(scan_log(&cfg, &idx, error, sizeof(error)), "scan appended");
    expect_true(idx.count == 2U && idx.local_max_seq == 2U, "index appended");

    read_first_raw(path, header, payload, &payload_len);
    imported = true;
    expect_true(import_record(&cfg, &idx, header, payload, payload_len, &imported, error, sizeof(error)), "skip duplicate import");
    expect_true(!imported && idx.count == 2U, "duplicate not imported");

    payload[0] ^= 0x01U;
    expect_true(!validate_record(cfg.key, header, payload, payload_len, error, sizeof(error)), "corrupt payload rejected");
    (void)unlink(path);
}

static void test_public_api(void) {
    char source_path[64];
    char target_path[64];
    uint8_t key[PICOREPLICATE_KEY_BYTES];
    struct pr_seen_record source_seen[16];
    struct pr_seen_record target_seen[16];
    struct pr_index source_index;
    struct pr_index target_index;
    struct pr_record_meta meta;
    uint8_t header[PR_RECORD_HEADER_LEN];
    uint8_t payload[PR_MAX_PAYLOAD];
    size_t payload_len = 0;
    bool imported = false;

    make_temp_path(source_path);
    make_temp_path(target_path);
    memset(key, 0x3c, sizeof(key));
    pr_index_init(&source_index, source_seen, 16U, 0x2001U);
    pr_index_init(&target_index, target_seen, 16U, 0x2002U);

    expect_true(pr_log_scan_path(source_path, key, &source_index) == PR_OK, "api scan source");
    expect_true(pr_log_append_path(source_path, key, &source_index, "event", 5U, 123456U, &meta) == PR_OK, "api append");
    expect_true(meta.node_id == 0x2001U && meta.seq == 1U && source_index.local_max_seq == 1U, "api append meta");

    read_first_raw(source_path, header, payload, &payload_len);
    expect_true(pr_record_validate(key, header, payload, payload_len, &meta) == PR_OK, "api validate");
    expect_true(pr_log_import_path(target_path, key, &target_index, header, payload, payload_len, &imported, &meta) == PR_OK, "api import");
    expect_true(imported && target_index.count == 1U, "api imported");
    imported = true;
    expect_true(pr_log_import_path(target_path, key, &target_index, header, payload, payload_len, &imported, NULL) == PR_OK, "api duplicate import");
    expect_true(!imported && target_index.count == 1U, "api duplicate skipped");

    (void)unlink(source_path);
    (void)unlink(target_path);
}

static void test_replication_policies(void) {
    const struct pr_repl_peer peers[3] = {
        { 0x3001U, "az1" },
        { 0x3002U, "az1" },
        { 0x3003U, "az2" }
    };
    struct pr_repl_target targets[3];
    struct pr_repl_view view;

    expect_true(pr_zone_valid("A1b2"), "valid zone");
    expect_true(!pr_zone_valid("bad-zone"), "invalid zone punctuation");
    expect_true(pr_repl_init_targets(targets, peers, 3U, PR_REPL_FIRE_AND_FORGET) == PR_OK, "init repl targets");
    expect_true(pr_repl_eval(targets, 3U, PR_REPL_FIRE_AND_FORGET, &view) == PR_WAIT_SATISFIED, "fire and forget satisfied");
    expect_true(view.target_count == 3U, "fire and forget view");
    expect_true(pr_repl_set_forward_policy(targets, 3U, 0x3002U, PR_REPL_COMMIT_ZONE) == PR_OK, "set chain policy");
    expect_true(targets[1].forward_policy == PR_REPL_COMMIT_ZONE, "chain policy stored");

    expect_true(pr_repl_eval(targets, 3U, PR_REPL_ACK_ALL, NULL) == PR_WAIT_PENDING, "ack all pending");
    expect_true(pr_repl_mark(targets, 3U, 0x3001U, PR_TARGET_ACKED) == PR_OK, "ack first");
    expect_true(pr_repl_mark(targets, 3U, 0x3002U, PR_TARGET_COMMITTED) == PR_OK, "commit second");
    expect_true(pr_repl_eval(targets, 3U, PR_REPL_ACK_ZONE, &view) == PR_WAIT_PENDING, "ack zone waits for every zone majority");
    expect_true(view.acked_count == 2U && view.committed_count == 1U && view.zone_count == 2U, "zone view counts");
    expect_true(pr_repl_mark(targets, 3U, 0x3003U, PR_TARGET_ACKED) == PR_OK, "ack third");
    expect_true(pr_repl_eval(targets, 3U, PR_REPL_ACK_ZONE, NULL) == PR_WAIT_SATISFIED, "ack zone satisfied");
    expect_true(pr_repl_eval(targets, 3U, PR_REPL_COMMIT_ALL, NULL) == PR_WAIT_PENDING, "commit all pending");
    expect_true(pr_repl_mark(targets, 3U, 0x3001U, PR_TARGET_FAILED) == PR_OK, "fail first");
    expect_true(pr_repl_eval(targets, 3U, PR_REPL_ACK_ALL, NULL) == PR_WAIT_FAILED, "ack all fails on failed target");

    expect_true(pr_repl_init_targets(targets, peers, 3U, PR_REPL_ACK_ZONE) == PR_OK, "reinit repl targets");
    expect_true(pr_repl_mark(targets, 3U, 0x3001U, PR_TARGET_COMMITTED) == PR_OK, "zone commit first");
    expect_true(pr_repl_mark(targets, 3U, 0x3002U, PR_TARGET_COMMITTED) == PR_OK, "zone commit second");
    expect_true(pr_repl_mark(targets, 3U, 0x3003U, PR_TARGET_COMMITTED) == PR_OK, "zone commit third");
    expect_true(pr_repl_eval(targets, 3U, PR_REPL_COMMIT_ZONE, NULL) == PR_WAIT_SATISFIED, "commit zone satisfied");
}

int main(void) {
    test_crypto();
    test_log_roundtrip();
    test_public_api();
    test_replication_policies();
    (void)printf("picoreplicate tests passed\n");
    return 0;
}
#endif
