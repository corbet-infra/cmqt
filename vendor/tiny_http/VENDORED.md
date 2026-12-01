# tiny_http, vendored and patched

This is tiny_http 0.12.0 (MIT OR Apache-2.0, <https://github.com/tiny-http/tiny-http>, the
version `Cargo.lock` pinned), used through `[patch.crates-io]` in the workspace manifest. `src/`
was taken byte for byte from the crate published on crates.io; its examples, benches and tests
are not here. `Cargo.toml` is upstream's without the dev-dependencies and with `unused` warnings
allowed.

Every changed place in `src/` carries the marker `PATCH (cmqt)`. The patch is the difference
between the commit that added this directory and the one after it: 5 files, 85 lines added, 27
removed.

## Why

Upstream sets no timeout on a connection and, when a request is dropped with part of its body
unread, reads the rest on the thread that drops it, into a buffer of the whole announced length.
For `cmqt flush` that meant: three connections that announce a body and never send it held all
three request threads for as long as they liked, and one request with an absurd `Content-Length`
ended the process (the allocation fails, or the capacity overflows).

## What the patch does

| File | Change |
|---|---|
| `src/lib.rs` | `IO_TIMEOUT` (10 s); every accepted connection gets it as read and as write timeout before it is used. A connection that is silent for 10 s (in a request line, in a body, between two requests, or not taking an answer) is closed. |
| `src/connection.rs` | `Connection::set_timeouts`, used by the line above. |
| `src/util/equal_reader.rs` | Dropping the body reader no longer reads. It sends the number of unread bytes through its channel (the channel was there, with a result nobody received). Nothing is allocated by the announced length any more. The unit test of the old drain is adjusted. |
| `src/request.rs` | The receiving end of that channel is kept in the `Request` (`unread_body`) and handed to the connection (`take_unread_body`). |
| `src/client.rs` | Before the connection reads its next request it waits for the previous request's body reader to be gone, as it did, and then skips what that left unread, itself, on the connection's own thread, 4 KiB at a time (`skip_unread`). With more than 64 KiB unread (`UNREAD_MAX`), or when the bytes do not come, the connection is closed. Unread body bytes are never taken for a request. |

A request thread of the application therefore never waits for bytes it did not ask for, and when
it reads a body that does not come, its read ends after 10 s.

## Known and unchanged

- An idle keep-alive connection is closed after 10 s as well (one timeout for every read).
- A `Transfer-Encoding: chunked` body that is not read is not skipped (upstream behaviour): what
  follows on the connection is read as the next request line. `cmqt flush` answers such requests
  without reading them only on refusal.
- A `Content-Length` that does not fit a `usize` is ignored (upstream behaviour).
