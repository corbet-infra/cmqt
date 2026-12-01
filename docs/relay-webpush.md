# Web Push from the relay

The rare alert that needs a person goes to a phone as a standard Web Push notification:
`cmqt flush` (HTTP mode) signs it (VAPID, RFC 8292), encrypts it for each subscribed browser
(RFC 8291, `aes128gcm`) and hands it to that browser's push service (RFC 8030). Apple's and
Google's services deliver it; they cannot read it. The status page (`web/`) is what subscribes.

## Relay

```toml
screen_password_file = "/home/user/relay/screen.pw"   # needed: the login of the subscribe endpoint

[webpush]
vapid_private_key_file = "/home/user/relay/vapid.key"       # mode 0600
subject = "mailto:ops@example.org"                          # or an https: URL
subscriptions_file = "/home/user/relay/subscriptions.json"  # the relay owns it
# allow_origins = ["https://status.example.org"]            # only when the page is on another origin
```

Without `[webpush]` the endpoints do not exist and nothing changes. With a `[webpush]` that
cannot be used (key file missing, readable by others or not a P-256 key; a bad `subject`; no
`screen_password_file`) the relay starts all the same and carries metrics and logs as before:
push is off, the reason is logged once and `cmqt_flush_push_config_errors_total` is 1.

| Item | Rule |
|---|---|
| Key | A P-256 private key: PEM (PKCS#8 `PRIVATE KEY` or SEC1 `EC PRIVATE KEY`), the raw 32-byte scalar, or that scalar as base64url text. `openssl ecparam -name prime256v1 -genkey -noout -out vapid.key` makes one. The browsers bind a subscription to the public key: a new key means subscribing again. |
| Subscriptions | At most 16, one per endpoint (a known endpoint replaces its entry). The file is JSON, mode 0600 (an endpoint URL is a capability), written to a temporary file and renamed over the old one. An absent file is an empty list. A file that is there and cannot be read or parsed is left exactly as it is: push then has no subscriptions, subscribing and unsubscribing answer 500 (`cmqt_flush_push_store_errors_total`), and nothing is written until the file is repaired or removed and the relay restarted. |
| Endpoint hosts | Any public https host name is accepted (browsers change their push hosts; Chrome's is `jmt17.google.com` today, `fcm.googleapis.com` before). Address literals and local names are refused, and a message is only ever sent to a public address, so a subscription cannot make the relay post into a private network: loopback, private, link-local, shared (100.64/10), 192.0.0.0/24, benchmarking (198.18/15), documentation, 0/8, 240/4, multicast, and for IPv6 also unique and site local, the overlay range 200::/7 and NAT64 (64:ff9b::/96, 64:ff9b:1::/48; a relay on an IPv6-only network with DNS64 could therefore not reach an IPv4-only push service). |
| Sending | A request only queues the message (at most 16 waiting, then 503). Each credential, that is each device token and the screen login, may have 30 messages accepted in any ten minutes; its 31st gets 429 (`cmqt_flush_push_rate_limited_total`), and nobody else's are affected. One dispatcher thread sends it to every subscription on threads of their own, at most 4 at once, each one HTTPS request by hand like the outside probes (rustls, webpki roots, 10 s as a whole). No request thread, drain or the tokio worker waits for it. When no thread can be started the dispatcher sends that message itself (`cmqt_flush_push_thread_errors_total`). |
| Request | `POST <endpoint>` over HTTP/1.1 with `Authorization: vapid t=<JWT>, k=<public key>`, `Content-Encoding: aes128gcm`, `TTL: 86400`, `Urgency: high`. The JWT is ES256 with `aud` the endpoint's origin, `sub` the configured subject and `exp` 12 hours ahead. |
| Result | 2xx: sent. 404 or 410: the subscription is gone and is removed from the file. Anything else: failed, logged with the status and what the push service said (only the endpoint's host is logged). Nothing is retried; the push service keeps a message for an offline phone for the TTL. |
| Payload | The message JSON (`title`, `body`, `tag`, `url`), at most 3 KiB; with the 86-byte header and the tag it stays below the 4096 bytes push services take. A new sender key and salt for every message and subscription. |

Endpoints (paths end in these, a prefix in front is fine):

| Request | Authorised by | Answer |
|---|---|---|
| `GET /push/vapid` | nothing (it is public) | `{"publicKey":"<base64url>"}` |
| `POST /push/subscribe`, body a browser's `PushSubscription` JSON | HTTP Basic, user `screen` | 201 stored, 200 replaced, 400 invalid, 409 when 16 are stored |
| `DELETE /push/subscribe`, body `{"endpoint":"..."}` | HTTP Basic, user `screen` | `{"removed":true}` or `false` |
| `POST /push/send`, body `{"title":..,"body":..,"tag":..,"url":..}` | a device bearer token of the tokens file | 202 `{"status":"queued","subscriptions":n}`, 400 invalid, 429 above 30 in ten minutes for this token, 503 queue full |
| `POST /push/test` | HTTP Basic, user `screen` | as `send`, with a fixed test message |

`title` is required; `tag` makes a later notification replace an earlier one with the same tag;
`url` is opened by a tap and must be a path of the page: one leading `/`, no `//`, no backslash,
no scheme. The service worker resolves it against its own origin and opens the start page for
anything that would lead elsewhere, so a notification never opens another site. Unknown fields are
refused.

Who may ask is settled before any body is read. A request that is not authorised gets its 401 at
once. A body is read only for `subscribe` and `send`, only with a `Content-Length` (411 without)
and only up to 3 KiB (413 above, by the announced length alone). The metrics and log intake
refuses a `Content-Length` above its 8 MiB by the length alone as well.

A body that is announced and not read never holds a request thread: the HTTP library is vendored
and patched for that (`vendor/tiny_http/VENDORED.md`). Inside a request every read and write has
10 s, a request head 30 s in all; between requests a connection may be idle for 75 s. Nothing is
allocated by an announced length; a body that is wanted and does not come ends the read after
10 s. An answer given while the request's body was not read to its end,
chunked or not, carries `Connection: close` and the connection ends after it: the relay sits
behind a proxy that shares its connections between clients, and no unread byte may ever be taken
for the next request.

Counters (on `/metrics` and, with the relay's own series, on the box):
`cmqt_flush_push_requests_total`, `cmqt_flush_push_dropped_total`, `cmqt_flush_push_sent_total`,
`cmqt_flush_push_failed_total`, `cmqt_flush_push_removed_total`,
`cmqt_flush_push_rate_limited_total`, `cmqt_flush_push_config_errors_total`,
`cmqt_flush_push_store_errors_total`, `cmqt_flush_push_thread_errors_total`.

## Page

The build puts five more files beside `index.html`: `manifest.webmanifest`, `sw.js`,
`icon-192.png`, `icon-512.png` and `apple-touch-icon.png` (the icons are drawn by `web/icon.mjs`
at build time; the repository holds no image). They must be served at the root of the page's
origin. No npm dependency was added.

The page shows one line, "Alerts on this phone", with Turn on, Send test and Turn off. Nothing is
asked before a tap. The screen password is asked for each of the three actions and is not kept.
The service worker only shows notifications and opens the page on a tap; it has no fetch handler,
so the page loads as before.

The page calls `/push/...` on its own origin, always: neither a link nor anything in the page can
point it elsewhere, because the screen password and the subscription go there. The public door
routes `/push/*` to the relay. For development the build can name another address
(`CMQT_PUSH_BASE=https://... npm run build`); that origin then has to be listed under
`allow_origins`.

### On an iPhone (iOS 16.4 or later)

1. Open the status page in Safari.
2. Share, then "Add to Home Screen". Web Push exists on iOS only for a page installed this way;
   in a Safari tab the page shows this hint instead of the buttons.
3. Open "Status" from the Home Screen.
4. Tap "Turn on" and allow notifications.
5. Enter the screen password, OK.
6. Tap "Send test": the notification arrives within seconds.

### On an Android phone (Chrome)

1. Open the status page in Chrome. Installing it (menu, "Add to Home screen") is optional.
2. Tap "Turn on" and allow notifications.
3. Enter the screen password, OK.
4. Tap "Send test".

"Turn off" removes the subscription from the phone and from the relay.

## What was checked

The encryption reproduces the example of RFC 8291 section 5 byte for byte. A headless Chromium
with the built page subscribed at Google's push service, the relay sent the test message, and the
service worker showed it. Apple's, Google's and Mozilla's push hosts answer HTTP/1.1 requests
(their documentation does not state an HTTP version; the reference Node library `web-push` sends
HTTP/1.1 as well). Delivery to an iPhone has not been tried.
