# Outside probes and the relay's own series

Two features of `cmqt flush` in HTTP mode. Both produce ordinary metric lines and hand them to
the metrics lane exactly where a device's converted request goes (pack, compress, seal, the
metrics queue or the socket), so the receiver needs nothing for them. Both run on threads of
their own, never on a request thread or a drain.

## Outside probes

Public HTTPS names are checked from the relay's host, outside our network. Set `probes_file` in
the flush config to a TOML file (`deploy/probes.example.toml`); without the key nothing is probed.

```toml
[defaults]            # all optional
interval_s = 60       # 1 to 86400
timeout_s = 10        # 1 up to interval_s; bounds one whole probe
user_agent = "corbet-o11y-probe/1"

[[probe]]
software = "webapp"            # label
host = "app.example.org"        # HTTPS on 443; SNI and Host are this name
path = "/"                     # default "/"
expect = "below-500"           # "below-500" (default) | "200" | "below-400"
```

| Item | Rule |
|---|---|
| Request | One `GET` per probe and interval over a new TLS connection (`Connection: close`). Redirects are not followed. Only the status line is read (at most 8 KiB of the answer), the body is not. |
| Certificate | Verified against the webpki roots compiled into the binary, for the name `host`. |
| Schedule | The probes are spread evenly over the interval. At most 4 run at once; a due probe waits for a free place. A probe late by more than an interval is not caught up. |
| File | Read again when its modification time or size changes; no restart. Any bad value refuses the whole file: the previous list stays, the failure is logged once and counted in `cmqt_flush_probe_config_errors_total`. At most 256 probes. Unknown keys are refused. |
| Client | rustls over a plain TCP socket, by hand (no HTTP client): that hands out the leaf certificate. Its notAfter is read by a small DER walk in `probe.rs`. No dependency was added. |

Series, each with the tags `software` and `host`:

| Series | Value |
|---|---|
| `corbet_probe_up` | 1 when the TLS handshake verified AND the status matches `expect`, else 0. |
| `corbet_probe_http_status` | The status; 0 when there was none. |
| `corbet_probe_duration_seconds` | From before the name lookup to the status line (or the failure). |
| `corbet_probe_cert_not_after_seconds` | The leaf's notAfter as Unix time. Left out when the handshake did not verify. |
| `corbet_probe_failure` | 1, only on failure, with the extra tag `reason`. |

| `reason` | When |
|---|---|
| `dns` | The name did not resolve. |
| `connect` | No address accepted the TCP connection. |
| `tls` | The handshake failed: untrusted or expired certificate, wrong name, protocol error. |
| `timeout` | `timeout_s` ran out while connecting, in the handshake or waiting for the status line. The deadline is absolute: every read and write gets only the time left, so a server that trickles bytes cannot stretch it. |
| `status` | The status does not match `expect`, or the answer was not HTTP (status 0). |

Known limit: the name lookup is the system resolver's and is not cut short by `timeout_s`; a
resolver that hangs holds one of the 4 places for as long as the resolver itself waits.

## The relay's own series

Every 60 s every counter of the flush side (`cmqt_flush_*`, both lanes: requests, bad requests,
points, datagrams, oversize, queue errors and timeouts, 503s, truncated log records, probes, ...)
is emitted under its existing name with the tag `job="relay"`, so every loss the relay counts can
be queried on the box. With them, once the governor has measured:

| Series | Value |
|---|---|
| `cmqt_flush_governor_delay_ms` | The delay the CPU governor currently puts before a request. |
| `cmqt_flush_cpu_share` | Measured CPU share of a core (30 s window). |
| `cmqt_flush_rss_bytes` | Resident memory of the relay processes, as the governor sums it. |
| `cmqt_flush_cache_bytes` | Size of the history cache; left out when the cache is off. |

On by default; `[self_metrics] enabled = false` in the flush config turns it off.

## When the relay's own lines cannot be sent

This holds for probe results and for the relay's own series. A batch that cannot be handed over
(queue or socket error) is dropped and counted in `cmqt_flush_internal_send_errors_total` only,
never in `cmqt_flush_queue_errors_total` or `cmqt_flush_send_errors_total`: those stay the
devices' losses. One such batch is handed over at a time; one that comes while another is still on
its way, or within 30 s of a failed one, is dropped unsent and counted in
`cmqt_flush_internal_dropped_total`, so during a broker outage the relay's own lines do not line
up in front of the devices' requests. The next round carries the current values anyway. A probe
that ends in a panic frees its place and is counted in `cmqt_flush_probe_panics_total`.
Batches of the relay's own lines do not count into `cmqt_flush_messages_total`; their datagrams
count into `cmqt_flush_datagrams_total` like any other.
