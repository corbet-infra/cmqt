# tiny_http, vendored and patched

This is tiny_http 0.12.0 (MIT OR Apache-2.0, <https://github.com/tiny-http/tiny-http>, the
version `Cargo.lock` pinned), used through `[patch.crates-io]` in the workspace manifest. `src/`
was taken byte for byte from the crate published on crates.io; its examples, benches and tests
are not here. `Cargo.toml` is upstream's without the dev-dependencies and with `unused` warnings
allowed.

Every changed place in `src/` carries the marker `PATCH (cmqt)`. The patch is the difference
between the commit that added this directory and its current state: 6 files, 248 lines added, 28
removed (`git diff <that commit> -- vendor/tiny_http/src`).

## Why

Upstream sets no timeout on a connection. When a request is dropped with part of its body unread,
it reads the rest on the thread that drops it, into a buffer of the whole announced length; and a
chunked body that was not read is not skipped at all, so its bytes are read as the next request of
the connection. For `cmqt flush` that meant: three connections that announce a body and never
send it held all three request threads for as long as they liked; one request with an absurd
`Content-Length` ended the process (the allocation fails, or the capacity overflows); and, behind
a proxy that shares its connections to the relay between clients, a refused chunked request could
slip a second request in (a request desync in front of every client).

## What the patch does

A connection carries on only after a request whose body was read to its end. In every other case
the answer says `Connection: close` and the connection ends; no unread byte is ever looked at as
a request, and no request thread reads bytes it did not ask for.

| File | Change |
|---|---|
| `src/lib.rs` | `IO_TIMEOUT` (10 s); every accepted connection gets it as read and as write timeout before it is used, and a second handle of the socket goes to the connection, which changes the read timeout by phase. |
| `src/connection.rs` | `Connection::set_timeouts` and `set_read_timeout`, used for that. |
| `src/util/equal_reader.rs` | Dropping the body reader no longer reads anything, and so allocates nothing by the announced length. The unit test of the old drain is adjusted. |
| `src/request.rs` | `TrackedBody` wraps every body that stays on the socket (a `Content-Length` above 1024, or chunked) and knows whether it was read to its end: a counted-down length, or for a chunked body the read of nothing after the last chunk. The `Request` holds that state (`body_pending`) and a channel that closes when the reader is dropped (`body_gone`), and hands both to the connection (`take_body_watch`). `respond_impl` adds `Connection: close` to an answer given while the body is pending. A `Content-Length` that is not a number that fits, or more than one `Content-Length` header, leaves the end of the body unknown: such a request gets no body and its body counts as pending for good, so its connection ends too (upstream read what followed as the next request). The same for a request with both `Transfer-Encoding` and `Content-Length`: it is read as chunked, as upstream does, and the connection ends after it, because something in front of this server may have believed the other header. |
| `src/response.rs` | `Response::closing`, which adds that header (`add_header` refuses it). |
| `src/client.rs` | Before the connection reads its next request it waits for the previous request's body reader to be gone, as it did. If that body was not read to its end, the connection takes no further request, also when it was the client's last anyway (`Connection: close`, HTTP/1.0): on its own thread it still reads and throws away what the client sends, up to 64 KiB (`LINGER_MAX`) and for 10 s in all (`LINGER_TIMEOUT`) or until the client closes, so the client can read the answer instead of meeting a reset; then the connection is closed. The timeouts by phase: waiting for the first byte of a request, 75 s (`IDLE_TIMEOUT`; an idle connection costs a parked thread, and a proxy that reuses connections must not meet a closing one); from that byte on, 10 s per read (`IO_TIMEOUT`), and the whole request head within 30 s (`HEAD_TIMEOUT`) and 64 KiB (`HEAD_MAX`), however its bytes are spaced; then 10 s per read of the body. |

Bodies of at most 1024 bytes with a `Content-Length` are unchanged: upstream takes them in with
the request head, so they are never unread on the socket and such a connection carries on.

## Known and unchanged

- A connection that never sends anything holds a thread of the library's pool for 75 s.
- An application that takes the raw stream (`into_writer`, `upgrade`) writes its own answer, so
  no `Connection: close` is added there; the connection is closed all the same.
