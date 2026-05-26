# picoreplicate

`picoreplicate` is a tiny append-only binary log replication engine for hostile internal networks.

It keeps the trusted core small: one C source file, no plugins, no shell-outs, no config files, no dynamic protocol negotiation, and a fixed binary record format. Every log record is authenticated with a shared 256-bit key before it is accepted or streamed.

## What it does

- Appends local payloads to a binary event log.
- Validates the whole log at startup and fails closed on malformed, truncated, duplicate, or unauthenticated records.
- Streams records over a single TCP connection after a challenge/response HMAC handshake.
- Imports only unseen `(node-id, seq)` records so logs can be replayed or pulled repeatedly.
- Uses stable node identities and monotonic per-node sequence numbers.
- Exposes small C primitives for applications that want to own transport, scheduling, peer lists, and retry policy.

## Non-goals

- No membership service.
- No DNS, discovery, gossip, TLS stack, plugins, or config language.
- No hidden background threads in the C API.
- No opaque database dependency.

Applications decide who peers are, how bytes move, and when to retry. `picoreplicate` decides whether a record is well-formed, authenticated, unseen, durable, and whether a caller-supplied replication policy has been satisfied.

## Build

```sh
make
make test
```

The implementation targets small POSIX/Linux services.

`make` builds both:

- `picoreplicate` - the one-purpose CLI replication tool.
- `libpicoreplicate.a` - the embeddable no-`main()` C API object archive.

## Quick start

Use a 32-byte shared key encoded as 64 hex characters:

```sh
KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

Create a record on node A:

```sh
./picoreplicate --log node-a.prl --node-id 0x1001 --key "$KEY" --append-text "hello"
```

Serve node A's records:

```sh
./picoreplicate --log node-a.prl --node-id 0x1001 --key "$KEY" --listen 127.0.0.1:7701
```

Pull them into node B:

```sh
./picoreplicate --log node-b.prl --node-id 0x1002 --key "$KEY" --connect 127.0.0.1:7701
```

## Record format

Each record is:

```text
80-byte header + payload
```

Header fields are little-endian:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `PRL1` |
| 4 | 2 | version `1` |
| 6 | 2 | header length `80` |
| 8 | 8 | writer node id |
| 16 | 8 | writer sequence |
| 24 | 8 | unix time in milliseconds |
| 32 | 4 | payload length, max 65536 |
| 36 | 4 | CRC32 of payload |
| 40 | 4 | flags, currently `0` |
| 44 | 4 | reserved, must be `0` |
| 48 | 32 | HMAC-SHA256 over the header with this field zeroed, then payload |

## Usage

Generate and protect a 32-byte key outside `picoreplicate`; pass it as 64 lowercase or uppercase hex characters.

Append a local event:

```sh
./picoreplicate --log node-a.prl --node-id 0x1001 --key HEX64 --append-text "event body"
```

Inspect a log:

```sh
./picoreplicate --log node-a.prl --node-id 0x1001 --key HEX64 --dump
```

Serve records from one explicit address:

```sh
./picoreplicate --log node-a.prl --node-id 0x1001 --key HEX64 --listen 10.0.0.10:7701
```

Pull and merge records into another node:

```sh
./picoreplicate --log node-b.prl --node-id 0x1002 --key HEX64 --connect 10.0.0.10:7701
```

For supervisor-driven one-shot serving:

```sh
./picoreplicate --log node-a.prl --node-id 0x1001 --key HEX64 --listen 10.0.0.10:7701 --once
```

## Embedding from C

Include `src/picoreplicate.h` and either link `libpicoreplicate.a` or compile `src/picoreplicate.c` with `-DPICOREPLICATE_NO_MAIN`.

Core primitives:

| Function | Purpose |
| --- | --- |
| `pr_index_init` | Bind caller-owned fixed index storage to a local node id. |
| `pr_log_scan_path` | Validate an existing log and rebuild the seen-record index. |
| `pr_log_append_path` | Append and fsync a local authenticated record. |
| `pr_record_build` | Build an authenticated record header for app-owned storage/transport. |
| `pr_record_validate` | Validate record structure, CRC32, and HMAC before accepting input. |
| `pr_log_import_path` | Validate, deduplicate, append, and index a received record. |
| `pr_index_contains` / `pr_index_add` | Let applications use their own transport loop while retaining deterministic merge rules. |
| `pr_repl_init_targets` | Create a caller-owned target set from fixed node ids and alphanumeric zones. |
| `pr_repl_mark` | Mark a target as acked, committed, or failed as transport callbacks arrive. |
| `pr_repl_eval` | Decide whether a write can return under fire-and-forget, all-node, or zone-majority policy. |
| `pr_repl_set_forward_policy` | Attach a different downstream policy to a target for chain/fan-out replication. |

Minimal file-backed use:

```c
#include "picoreplicate.h"

static struct pr_seen_record seen[1024];
static struct pr_index index;
static const uint8_t key[PICOREPLICATE_KEY_BYTES] = { /* 32 bytes */ };

void start(void) {
    pr_index_init(&index, seen, 1024, 0x1001);
    if (pr_log_scan_path("picowal.prl", key, &index) != PR_OK) {
        /* fail closed */
        return;
    }
}

bool append_event(const void *payload, size_t payload_len, uint64_t now_ms) {
    return pr_log_append_path("picowal.prl", key, &index, payload, payload_len, now_ms, NULL) == PR_OK;
}
```

For a custom transport, send `PICOREPLICATE_RECORD_HEADER_BYTES` followed by the payload. On receive, call `pr_record_validate` first, then `pr_log_import_path` or your own append routine.

Typical application flow:

1. Initialize fixed storage with `pr_index_init`.
2. Call `pr_log_scan_path` during startup; refuse service if it fails.
3. On local write, call `pr_log_append_path` or `pr_record_build` plus your own hardened append path.
4. Send the header and payload to selected peers.
5. Mark peer outcomes with `pr_repl_mark`.
6. Return to the caller when `pr_repl_eval` says the selected policy is satisfied.
7. On inbound records, call `pr_record_validate` before import or forwarding.

## Zone-aware return policies

`picoreplicate` keeps transport outside the trusted core. Applications wire records to peers however they like, then feed peer outcomes into a deterministic policy evaluator.

Policies:

| Policy | Return condition |
| --- | --- |
| `PR_REPL_FIRE_AND_FORGET` | Return immediately after the caller queues/sends the record. |
| `PR_REPL_ACK_ALL` / `PR_REPL_ACK_EVERY` | Every target has acknowledged receipt. |
| `PR_REPL_COMMIT_ALL` / `PR_REPL_COMMIT_EVERY` | Every target has completed and hardened the write. |
| `PR_REPL_ACK_ZONE` | More than 50% of targets in each alphanumeric zone have acknowledged. |
| `PR_REPL_COMMIT_ZONE` | More than 50% of targets in each alphanumeric zone have completed and hardened. |

Example with three targets and chain/fan-out hints:

```c
struct pr_repl_peer peers[] = {
    { 0x1002, "az1" },
    { 0x1003, "az1" },
    { 0x1004, "az2" }
};
struct pr_repl_target targets[3];

pr_repl_init_targets(targets, peers, 3, PR_REPL_FIRE_AND_FORGET);
pr_repl_set_forward_policy(targets, 3, 0x1002, PR_REPL_ACK_ZONE);
pr_repl_set_forward_policy(targets, 3, 0x1004, PR_REPL_COMMIT_ZONE);

/* Send to each target using your transport. Pass targets[i].forward_policy
   downstream if that target should fan out further. */

pr_repl_mark(targets, 3, 0x1002, PR_TARGET_ACKED);
pr_repl_mark(targets, 3, 0x1003, PR_TARGET_COMMITTED); /* commit also satisfies ack */
pr_repl_mark(targets, 3, 0x1004, PR_TARGET_ACKED);

if (pr_repl_eval(targets, 3, PR_REPL_ACK_ZONE, NULL) == PR_WAIT_SATISFIED) {
    /* safe to return for Ack Zone */
}
```

For a three-node deployment, include only remote peers in the target list for a local write. If node `0x1001` commits locally and sends to `0x1002` and `0x1003`, then:

| Policy | Remote return behavior |
| --- | --- |
| Fire and forget | Return after queueing/sending to both remotes. |
| Ack all | Return after both remotes acknowledge receipt. |
| Commit all | Return after both remotes report durable import. |
| Ack zone | Return after each zone represented by the remotes has `>50%` acknowledgements. |
| Commit zone | Return after each zone represented by the remotes has `>50%` durable imports. |

For chainable replication, set `targets[i].forward_policy` per peer and include that policy in your application-level replication message. A direct target can then fan out to its own target set using stricter or looser rules than the original caller.

## Failure model

- Malformed records fail validation and must not be forwarded.
- Duplicate `(node-id, seq)` records are ignored, not rewritten.
- `PR_TARGET_COMMITTED` satisfies ack-based policies.
- `PR_TARGET_FAILED` makes all-node policies fail immediately.
- Zone policies fail when a zone can no longer reach strict majority.
- Pending targets keep the policy pending unless the required all-node or zone threshold is already met.

## Safety defaults

- Refuses to run without `--log`, `--node-id`, `--key`, and exactly one mode.
- Accepts only non-empty alphanumeric zones shorter than `PICOREPLICATE_ZONE_BYTES`.
- Refuses malformed IPv4 endpoints and does no DNS lookup.
- Rejects peer handshakes that do not prove possession of the shared key.
- Rejects peers using the same node id as the local node.
- Rejects payloads larger than 64 KiB and indexes at most 65536 records per process.
- Opens only the explicit log path and explicit socket endpoint requested.
- Appends and `fsync`s accepted records before reporting success.
