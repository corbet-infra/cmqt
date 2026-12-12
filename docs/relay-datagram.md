# Relay datagram format, versions 1 to 5

`cmqt flush` (on the relay) sends, `cmqt unseal` (on the box) receives. The
path is one-way UDP; the box never answers. Everything below is big endian.

```text
offset  size  field
0       1     version, 1 (plaintext line protocol), 2 (one zstd frame), 3 (retired: one zstd frame with an older dictionary), 4 (one fragment of a log batch) or 5 (one zstd frame with the trained dictionary)
1       4     sender prefix: random per process start
5       8     sequence number: 0, 1, 2 ... per prefix, one per datagram
13      n+16  ChaCha20-Poly1305 ciphertext followed by the 16-byte tag
```

| Item | Rule |
|---|---|
| Key | One static 32-byte key. File holds 32 raw bytes or 64 hex characters. The file must have no group/other permission bits (0600); both tools refuse otherwise, except a systemd credential (0440 under `/run/credentials/`). |
| Nonce | 12 bytes: prefix (4) followed by sequence (8), taken from the header. A new prefix on every start keeps nonces unique across restarts (collision odds 2^-32 per restart pair); the counter keeps them unique within a run. |
| AAD | The 13 header bytes, so version, prefix and sequence are authenticated. |
| Plaintext | InfluxDB line protocol, newline-terminated lines, at most 1100 bytes. A line never splits across datagrams. A datagram is at most 1129 bytes, under the IPv6 minimum MTU of 1280. |
| Version 2 | The sealed plaintext is ONE complete zstd frame (level 3) of newline-terminated line protocol, filled with as many lines as keep the COMPRESSED size at or below 1100 bytes. Every datagram is compressed on its own: none depends on another, so a lost datagram loses only its own lines. The receiver decompresses with a limit of 256 KiB; a bad or larger frame counts as `malformed`. The sender (HTTP mode of `cmqt flush`) seals version 2; the legacy RabbitMQ consumer mode still seals version 1. A receiver accepts both. |
| Version 3 | Retired. As version 2, but the frame was compressed with an earlier trained dictionary (zstd dictionary id 3) that was built from recorded traffic of a real system and is therefore NOT part of this repository. Nothing in this tree sends version 3 (`datagram_format = 3` is refused). `cmqt unseal` still opens it when the key `legacy_dict_file` names that dictionary file (read at run time, id checked); without the key a version 3 datagram counts as `malformed`. Remove the key once no sender sends 3. |
| Version 4 | One fragment of a LOG batch, see below. Header, key, nonce and AAD are the same; only the plaintext differs. A receiver without `log_forward_url` authenticates and counts it and discards it. |
| Version 5 | As version 2, but the frame is compressed with the trained dictionary `crates/cmqt-relay/dict/relay-v5.zdict` (64 KiB, zstd dictionary id 5), compiled into both `cmqt flush` and `cmqt unseal`; a frame carries the id, so a receiver without the dictionary counts it `malformed`. The dictionary is trained by `tools/train-relay-dict.py` on neutral sample line protocol made by `tools/gen-relay-sample.py` (made-up hosts, addresses from 192.0.2.0/24 and 2001:db8::/32, paths below `/srv/example`; deterministic, so the file can be rebuilt byte for byte). Never train it on recorded traffic: a dictionary carries fragments of its training text and the file is published. Measured on held-out sample lines (trained on the first 70%, tested on the last 30%): 190533 to 159877 bytes (-16.1%) against plain zstd level 3; real traffic compresses somewhat differently. The sender emits version 5 only when `datagram_format = 5` is set in its config (default 2); switch it after the box runs a `cmqt unseal` that accepts 5. A receiver accepts 1, 2 and 5 (and 3 with `legacy_dict_file`). Retraining changes the dictionary and so needs a new version byte (the next free one is 6). |
| Version | A receiver rejects any version it does not know (`malformed`). A format change bumps the byte. |

## Version 4: log batches in fragments

Metrics lines fit a datagram; a batch of logs does not. The sender (`POST .../v1/logs` on
`cmqt flush`) turns every log record into one JSON line, collects the lines of a request into
batches of at most 64 KiB raw (a line never splits across batches), compresses each batch as ONE
zstd frame (level 3, no dictionary) and cuts the COMPRESSED bytes into fragments. The sealed
plaintext of a version 4 datagram:

```text
offset  size  field
0       4     batch id: a counter per sender process, from a random start
4       2     index of this fragment in its batch, from 0
6       2     count of fragments of the batch, 1 to 256
8       n     the fragment's bytes of the frame, 1 to 1092 (so the plaintext stays at most 1100)
```

| Item | Rule |
|---|---|
| Sequence space | Log datagrams are sealed by a sealer of their own: the same key, ANOTHER random prefix, its own sequence from 0. They wait in their own queue while metrics overtake them; in the metrics sequence space every waiting fragment would be a gap first and fall out of the 128-wide replay window soon after. The receiver tracks windows per prefix and tells the lanes apart by the version byte: version 4 is accounted in `log_received`, `log_gap`, `log_late` and `log_replays`, and `received`, `gap`, `late` and `replays` stay what they were, the metrics lane alone (the loss alert reads those). A running sender therefore uses TWO prefixes (metrics, logs; the log one appears with its first log datagram), so the receiver's 8 tracked prefixes cover four sender restarts, not eight. |
| Reassembly | Keyed by (prefix, batch id). With all `count` fragments present the frame is decompressed (limit 256 KiB) and forwarded; the order of arrival does not matter. A batch of one fragment needs no state. |
| Bounds | At most 256 incomplete batches and 2 MiB held (fragment bytes plus the slots of each batch); past either, the oldest incomplete batches are dropped. A batch whose first fragment is 120 s old is dropped: the bounds are the protection, the age only clears what never completes, and it is long because fragments of one batch arrive far apart when the sender paces logs behind a metrics backlog or with a low `log_rate_pps`. The age is checked when a datagram arrives, not by a timer. A fragment arriving after its batch was dropped starts a new incomplete batch, which ages out as well (it is counted again). |
| Loss | One lost fragment loses its whole batch (at most 64 KiB of lines). There is no retransmission. |
| Forwarding | Completed batches are POSTed to `log_forward_url` (VictoriaLogs `/insert/jsonline`) by a second forwarder with the same batching and single retry as the metrics one. At most 64 completed batches wait for it. |

### Sending order

Log datagrams never share a queue with metrics. With `amqp_url` they go into `log_queue`
(default `relay_log_datagrams`, capped by `log_queue_max_bytes`, default 64 MiB, oldest dropped
first); it is declared and drained from the start of the process, like the metrics queue, by a
task of its own: a log queue that cannot be declared is logged and retried there while metrics
run, and log requests answer 503 until it exists. A publish into it that is not confirmed within
10 s also answers 503 (`cmqt_flush_log_queue_timeouts_total`). The fragments of a batch are
published one after the other and the queue has one consumer, so a started batch is finished
before the next begins. The metrics drain
uses the token bucket of `rate_pps` and `burst` exactly as before. The log drain never takes a
token out of that bucket: it is credited only with tokens the FULL bucket could not hold, at most
5 at a time, and spends them at no more than `log_rate_pps` (default 100). So metrics are paced
the same with and without logs, both together stay within `rate_pps` over time, and while metrics
use the whole rate logs wait in their queue. Without `amqp_url` the log request itself waits for
such tokens, up to 20 s, then answers 503. At most two log requests are handled at once; a third
gets a 503, so one request thread stays free for metrics.

Known limit: the protobuf decoder refuses a string that is not valid UTF-8, so one record with
such a string fails its whole request with 400.

Known wart: only POST is the log intake. A GET on `/v1/logs` falls through to the
discovery routes (`/v1/<device>`), which read `logs` as a device name (403 unless a token
has that name); `/v1/metrics` is excluded there, `/v1/logs` is not.

### JSON line of a log record

| Field | Value |
|---|---|
| `_time` | RFC 3339, UTC, nanoseconds: `time_unix_nano`; if 0 `observed_time_unix_nano`; if 0 too, the relay's receive time. |
| `_msg` | The body as text. An empty body is `""`; the record is kept. |
| `severity` | `severity_text`, else the OTLP name of `severity_number` (`TRACE` to `FATAL4`); left out when neither is known. |
| attributes | Every resource attribute and record attribute as a string field, the key as it is. The record wins on a key in both. The keys `_time`, `_msg`, `_stream` and the empty key get the prefix `attr_`; so does an attribute named like a field the same line carries itself (`severity`, `scope`, `trace_id`, `span_id`, `truncated`). The prefix is repeated until no other attribute of the line has that name (`severity` beside `attr_severity` becomes `attr_attr_severity`), so a line never has a key twice. |
| `scope` | The scope name, when it has one. |
| `trace_id`, `span_id` | Hex, when not empty. |
| `truncated` | `"1"` when `_msg` was cut. |

Values: a string as it is; bool, int and double printed; bytes as hex; an array or key-value
list as compact JSON text. A line (newline included) is at most 16 KiB: a longer one has `_msg`
cut at a character boundary. A record above 16 KiB even with an empty `_msg` is dropped and
counted (`cmqt_flush_log_oversize_records_total`).

## Receiver accounting

| Counter | Meaning |
|---|---|
| `received` | Authenticated and accepted datagrams. |
| `gap` | Sum of sequence jumps per prefix (datagrams presumed lost). The first datagram of a prefix creates no gap. |
| `late` | Accepted out of order after its gap was counted. Net loss = `gap - late`. |
| `replays` | Authenticated but already seen, or more than 128 behind the newest. Dropped. |
| `auth_failures`, `malformed` | Bad tag or key; too short or unknown version. Dropped. |
| `log_received`, `log_gap`, `log_late`, `log_replays`, `log_auth_failures` | The same accounting for version 4 datagrams, apart from the counters above. |
| `log_discarded` | Version 4 datagrams discarded because no `log_forward_url` is set (they are in `log_received`). |
| `log_batches` | Batches completed and decompressed. |
| `log_incomplete_dropped`, `log_bound_dropped` | Incomplete batches dropped after 120 s, or to stay within the bounds. |
| `log_decompress_failures`, `log_duplicate_fragments`, `log_malformed_fragments` | Completed batch with a bad or oversized frame; fragment index already held; bad fragment header. |
| `log_forwarded`, `log_forward_errors`, `log_queue_dropped` | Batches VictoriaLogs accepted; given up after one retry; dropped because 64 were already waiting. |

The replay window is 128 sequence numbers per sender prefix; the 8 newest
prefixes are tracked. A sender that also relays logs holds two of them (one
per lane), so they cover four sender restarts. Loss while the box is down is the outage itself: UDP
has no acknowledgement and the sender cannot see it.

## Line protocol shape

VictoriaMetrics must run with `-influxSkipSingleField` so the series name is
the measurement. Metric names and attribute keys use the Prometheus
charset (other characters become `_`). Resource attributes are tags.

| OTLP | Lines |
|---|---|
| gauge, sum | `name value=X ts` |
| histogram | `name_bucket,le=B` (cumulative, `+Inf` last), `name_sum`, `name_count` |
| summary | `name,quantile=Q`, `name_sum`, `name_count` |
| exponential histogram | `name_sum`, `name_count`; buckets dropped, counted in `cmqt_flush_exp_histogram_buckets_dropped_total` |
