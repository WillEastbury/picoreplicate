#ifndef PICOREPLICATE_H
#define PICOREPLICATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PICOREPLICATE_VERSION 1U
#define PICOREPLICATE_KEY_BYTES 32U
#define PICOREPLICATE_RECORD_HEADER_BYTES 80U
#define PICOREPLICATE_RECORD_MAC_OFFSET 48U
#define PICOREPLICATE_RECORD_MAC_BYTES 32U
#define PICOREPLICATE_MAX_PAYLOAD_BYTES 65536U
#define PICOREPLICATE_ZONE_BYTES 16U

enum pr_status {
    PR_OK = 0,
    PR_ERR_INVALID,
    PR_ERR_AUTH,
    PR_ERR_CRC,
    PR_ERR_DUPLICATE,
    PR_ERR_LIMIT,
    PR_ERR_TRUNCATED,
    PR_ERR_IO
};

struct pr_seen_record {
    uint64_t node_id;
    uint64_t seq;
};

struct pr_index {
    struct pr_seen_record *entries;
    size_t count;
    size_t capacity;
    uint64_t local_node_id;
    uint64_t local_max_seq;
};

struct pr_record_meta {
    uint64_t node_id;
    uint64_t seq;
    uint64_t unix_time_ms;
    uint32_t payload_len;
    uint32_t payload_crc32;
    uint32_t flags;
};

enum pr_repl_policy {
    PR_REPL_FIRE_AND_FORGET = 0,
    PR_REPL_ACK_ALL,
    PR_REPL_COMMIT_ALL,
    PR_REPL_ACK_ZONE,
    PR_REPL_COMMIT_ZONE,
    PR_REPL_ACK_EVERY = PR_REPL_ACK_ALL,
    PR_REPL_COMMIT_EVERY = PR_REPL_COMMIT_ALL
};

enum pr_target_state {
    PR_TARGET_PENDING = 0,
    PR_TARGET_ACKED,
    PR_TARGET_COMMITTED,
    PR_TARGET_FAILED
};

enum pr_wait_result {
    PR_WAIT_PENDING = 0,
    PR_WAIT_SATISFIED,
    PR_WAIT_FAILED
};

struct pr_repl_peer {
    uint64_t node_id;
    char zone[PICOREPLICATE_ZONE_BYTES];
};

struct pr_repl_target {
    uint64_t node_id;
    char zone[PICOREPLICATE_ZONE_BYTES];
    enum pr_target_state state;
    enum pr_repl_policy forward_policy;
};

struct pr_repl_view {
    size_t target_count;
    size_t acked_count;
    size_t committed_count;
    size_t failed_count;
    size_t zone_count;
};

const char *pr_status_string(enum pr_status status);

void pr_index_init(struct pr_index *index, struct pr_seen_record *entries, size_t capacity, uint64_t local_node_id);
bool pr_index_contains(const struct pr_index *index, uint64_t node_id, uint64_t seq);
enum pr_status pr_index_add(struct pr_index *index, uint64_t node_id, uint64_t seq);
uint64_t pr_index_next_seq(const struct pr_index *index);

uint32_t pr_crc32(const void *data, size_t len);
void pr_hmac_sha256(const uint8_t key[PICOREPLICATE_KEY_BYTES],
                    const void *data, size_t len,
                    uint8_t out[PICOREPLICATE_RECORD_MAC_BYTES]);

enum pr_status pr_record_build(const uint8_t key[PICOREPLICATE_KEY_BYTES],
                               uint64_t node_id,
                               uint64_t seq,
                               uint64_t unix_time_ms,
                               const void *payload,
                               size_t payload_len,
                               uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                               struct pr_record_meta *meta);

enum pr_status pr_record_parse(const uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                               struct pr_record_meta *meta);

enum pr_status pr_record_validate(const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                  const uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                                  const void *payload,
                                  size_t payload_len,
                                  struct pr_record_meta *meta);

enum pr_status pr_log_scan_path(const char *log_path,
                                const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                struct pr_index *index);

enum pr_status pr_log_append_path(const char *log_path,
                                  const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                  struct pr_index *index,
                                  const void *payload,
                                  size_t payload_len,
                                  uint64_t unix_time_ms,
                                  struct pr_record_meta *meta);

enum pr_status pr_log_import_path(const char *log_path,
                                  const uint8_t key[PICOREPLICATE_KEY_BYTES],
                                  struct pr_index *index,
                                  const uint8_t header[PICOREPLICATE_RECORD_HEADER_BYTES],
                                  const void *payload,
                                  size_t payload_len,
                                  bool *imported,
                                  struct pr_record_meta *meta);

const char *pr_repl_policy_string(enum pr_repl_policy policy);
const char *pr_wait_result_string(enum pr_wait_result result);
bool pr_zone_valid(const char *zone);

enum pr_status pr_repl_init_targets(struct pr_repl_target *targets,
                                    const struct pr_repl_peer *peers,
                                    size_t target_count,
                                    enum pr_repl_policy forward_policy);

enum pr_status pr_repl_set_forward_policy(struct pr_repl_target *targets,
                                          size_t target_count,
                                          uint64_t node_id,
                                          enum pr_repl_policy forward_policy);

enum pr_status pr_repl_mark(struct pr_repl_target *targets,
                            size_t target_count,
                            uint64_t node_id,
                            enum pr_target_state state);

enum pr_wait_result pr_repl_eval(const struct pr_repl_target *targets,
                                 size_t target_count,
                                 enum pr_repl_policy policy,
                                 struct pr_repl_view *view);

#ifdef __cplusplus
}
#endif

#endif
